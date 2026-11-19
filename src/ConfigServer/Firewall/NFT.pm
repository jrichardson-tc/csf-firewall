# #
#   @app                ConfigServer Security & Firewall (CSF)
#                       Login Failure Daemon (LFD)
#   @website            https://configserver.dev
#   @docs               https://docs.configserver.dev
#   @download           https://download.configserver.dev
#   @repo               https://github.com/Aetherinox/csf-firewall
#   @copyright          Copyright (C) 2025-2026 Aetherinox
#                       Copyright (C) 2006-2025 Jonathan Michaelson
#                       Copyright (C) 2006-2025 Way to the Web Ltd.
#   @license            GPLv3
#   @updated            11.18.2026
#
#   This program is free software; you can redistribute it and/or modify
#   it under the terms of the GNU General Public License as published by
#   the Free Software Foundation; either version 3 of the License, or (at
#   your option) any later version.
#
#   This program is distributed in the hope that it will be useful, but
#   WITHOUT ANY WARRANTY; without even the implied warranty of
#   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
#   General Public License for more details.
#
#   You should have received a copy of the GNU General Public License
#   along with this program; if not, see <https://www.gnu.org/licenses>.
# #

# #
#   ConfigServer::Firewall::NFT
#
#   nftables backend (PHASE 2: translator + atomic apply).
#
#   csf still generates its rules as iptables command strings. This backend
#   translates that closed grammar (see docs/nftables/00-grammar-inventory.md)
#   into nftables rules in two modes:
#
#   BATCH MODE (csf start)
#       begin() ... rule()/restore_batch() ... commit()
#       Rules accumulate in an in-memory model. commit() renders the whole
#       `table ip csf` / `table ip6 csf` and loads it with ONE `nft -f`, which
#       the kernel applies atomically. The previous table is deleted inside the
#       same transaction, so a restart never leaves a window with no firewall
#       and a failed load leaves the old ruleset untouched.
#
#   LIVE MODE (everything else: lfd temp bans, csf -d / -td / -tr, ...)
#       Each rule() is applied immediately as a small transaction.
#       nft deletes rules by handle, so every rule carries
#       `comment "c:<hash of the rendered rule>"` and -D finds the handle by it.
#
#   Layout
#       One nft table per family, `ip csf` and `ip6 csf`, matching csf's
#       existing parallel IPv4 / IPv6 command streams. iptables tables map to
#       chains in that table: filter chains keep their names, the others are
#       prefixed (NAT_PREROUTING, RAW_PREROUTING, ...). csf never touches any
#       other nft table.
#
#   Errors
#       rule() and friends never die. They return error text, first line
#       beginning "nft:", and an empty list on success.
#
#   Not yet supported (translation fails with a clear message, and Config.pm
#   disables the related csf features for this backend):
#       -m set (ipset)                          Phase 3
#       -m recent, -m connlimit, FTP helper     Phase 4
# #

package ConfigServer::Firewall::NFT;

use strict;
use warnings;
use Carp qw( croak );
use Digest::SHA qw( sha1_hex );
use parent 'ConfigServer::Firewall::Base';

our $VERSION = '0.2.0';

sub name        { return 'nft' }
sub label       { return 'nftables' }
sub implemented { return 1 }

use constant TABLE_NAME => 'csf';

my %FAMILY_KW = ( 4 => 'ip', 6 => 'ip6' );

# #
#   Base chains
#
#   iptables built-in chain  ->  [ nft chain type, hook, priority ]
#   Priorities are numeric (same values as the dstnat/srcnat/raw/mangle/filter keywords).
# #

my %BASE =
(
    filter =>
    {
        INPUT       => [ 'filter',  'input',        0 ],
        OUTPUT      => [ 'filter',  'output',       0 ],
        FORWARD     => [ 'filter',  'forward',      0 ],
    },
    nat =>
    {
        PREROUTING  => [ 'nat',     'prerouting',   -100 ],
        INPUT       => [ 'nat',     'input',        100 ],
        OUTPUT      => [ 'nat',     'output',       -100 ],
        POSTROUTING => [ 'nat',     'postrouting',  100 ],
    },
    raw =>
    {
        PREROUTING  => [ 'filter',  'prerouting',   -300 ],
        OUTPUT      => [ 'filter',  'output',       -300 ],
    },
    mangle =>
    {
        PREROUTING  => [ 'filter',  'prerouting',   -150 ],
        INPUT       => [ 'filter',  'input',        -150 ],
        FORWARD     => [ 'filter',  'forward',      -150 ],
        OUTPUT      => [ 'filter',  'output',       -150 ],
        POSTROUTING => [ 'filter',  'postrouting',  -150 ],
    },
);

# the filter-table base chains are always declared so their policy is explicit
my @FILTER_BASE = qw( INPUT OUTPUT FORWARD );

# iptables targets that are NOT user chains
my %BUILTIN_TARGET = map { $_ => 1 } qw( ACCEPT DROP RETURN REJECT LOG REDIRECT DNAT SNAT MASQUERADE TRACE CT TARPIT QUEUE );

my %VERBS =
(
    '-A' => 'A', '--append'       => 'A',
    '-I' => 'I', '--insert'       => 'I',
    '-D' => 'D', '--delete'       => 'D',
    '-N' => 'N', '--new-chain'    => 'N',
    '-X' => 'X', '--delete-chain' => 'X',
    '-F' => 'F', '--flush'        => 'F',
    '-P' => 'P', '--policy'       => 'P',
    '-L' => 'L', '--list'         => 'L',
);

# options that only change how iptables prints / waits; meaningless here
my $IGNORED_OPT = qr/^(?:--wait|-w|-v|--verbose|-n|--numeric|--line-numbers|-x|--exact)$/;

my %ICMPV6_TYPE =
(
    'neighbor-solicitation'     => 'nd-neighbor-solicit',
    'neighbor-advertisement'    => 'nd-neighbor-advert',
    'router-solicitation'       => 'nd-router-solicit',
    'router-advertisement'      => 'nd-router-advert',
    'redirect'                  => 'nd-redirect',
);

my %RATE_UNIT =
(
    s => 'second', sec => 'second', second => 'second',
    m => 'minute', min => 'minute', minute => 'minute',
    h => 'hour',   hour => 'hour',
    d => 'day',    day => 'day',
);

my %TCP_FLAG = ( SYN => 'syn', ACK => 'ack', FIN => 'fin', RST => 'rst', URG => 'urg', PSH => 'psh' );

# #
#   Capability: is the nft binary present and executable
# #

sub available
{
    my ( $self ) = @_;
    my $bin = $self->{config}{NFT};
    return ( defined $bin and $bin ne '' and -x $bin ) ? 1 : 0;
}

# #
#   Tokenize
#
#   Split a shell-style command line honouring '...' and "..." and backslash
#   escapes (csf quotes its log prefixes and escapes some names with \_).
# #

sub _tokenize
{
    my ( $s ) = @_;
    my @t;

    pos( $s ) = 0;
    while ( $s =~ /\G\s*(?:'([^']*)'|"((?:[^"\\]|\\.)*)"|((?:\\.|[^\s'"\\])+))/gc )
    {
        my $v;
        if    ( defined $1 ) { $v = $1 }
        elsif ( defined $2 ) { $v = $2; $v =~ s/\\(.)/$1/g }
        else                 { $v = $3; $v =~ s/\\(.)/$1/g }
        push @t, $v;
    }

    return @t;
}

# #
#   Helpers › names
# #

sub _family
{
    my ( $self, $bin ) = @_;
    my $c = $self->{config};

    return 6 if defined $c->{IP6TABLES} and $bin eq $c->{IP6TABLES};
    return 4 if defined $c->{IPTABLES}  and $bin eq $c->{IPTABLES};
    return $bin =~ /ip6tables/ ? 6 : 4;
}

# filter chains keep their name; chains of other tables are prefixed so that
# e.g. nat's PREROUTING and raw's PREROUTING can live in the same nft table
sub _nftname
{
    my ( $self, $table, $chain ) = @_;
    return $table eq 'filter' ? $chain : uc( $table ) . '_' . $chain;
}

# #
#   Translate
#
#   @param      string|arrayref     $cmd        an iptables command (binary first)
#   @returns    hashref                         see _translate_tokens
#   @dies       "message\n"
# #

sub translate
{
    my ( $self, $cmd ) = @_;

    my @t = ref $cmd eq 'ARRAY' ? @{ $cmd } : _tokenize( $cmd );
    die "empty command\n" unless @t;

    my $bin = shift @t;
    return $self->_translate_tokens( $self->_family( $bin ), 'filter', \@t );
}

# #
#   Translate › Tokens
#
#   @returns    hashref
#                   family      4 | 6
#                   table       filter | nat | raw | mangle
#                   verb        A I D N X F P L
#                   chain       iptables chain name (undef if none)
#                   nftchain    nft chain name
#                   num         -I position (undef if none)
#                   policy      -P target
#                   text        rendered nft rule (A I D), without the comment tag
#                   key         short hash of text, used in the comment tag
#                   jump        nft chain this rule jumps to (undef if none)
# #

sub _translate_tokens
{
    my ( $self, $fam, $table, $tokens ) = @_;

    my @t = @{ $tokens };
    my ( $verb, $chain, $num, $policy );
    my @spec;

    while ( @t )
    {
        my $o = shift @t;

        if ( $o eq '-t' or $o eq '--table' )
        {
            $table = shift @t;
            die "option $o needs a value\n" unless defined $table;
            next;
        }

        next if $o =~ $IGNORED_OPT;

        if ( !defined $verb and exists $VERBS{ $o } )
        {
            $verb = $VERBS{ $o };

            if ( $verb =~ /^[AIDNP]$/ )
            {
                $chain = shift @t;
                die "option $o needs a chain name\n" unless defined $chain;
            }
            elsif ( @t and $t[0] !~ /^-/ )
            {
                $chain = shift @t;
            }

            if ( $verb eq 'I' and @t and $t[0] =~ /^\d+$/ )  { $num = shift @t }
            if ( $verb eq 'D' and @t == 1 and $t[0] =~ /^\d+$/ ) { die "deleting a rule by number is not supported\n" }
            if ( $verb eq 'P' ) { $policy = shift @t; die "--policy needs ACCEPT or DROP\n" unless defined $policy and $policy =~ /^(?:ACCEPT|DROP)$/ }

            next;
        }

        push @spec, $o;
    }

    die "no iptables command found in [" . join( ' ', @{ $tokens } ) . "]\n" unless defined $verb;
    die "unsupported table [$table]\n" unless exists $BASE{ $table };

    my $res = { family => $fam, table => $table, verb => $verb, chain => $chain, num => $num, policy => $policy };
    $res->{nftchain} = $self->_nftname( $table, $chain ) if defined $chain;

    if ( $verb =~ /^[AID]$/ )
    {
        my ( $text, $jump ) = $self->_spec( $fam, $table, \@spec );
        $res->{text}    = $text;
        $res->{key}     = substr( sha1_hex( $text ), 0, 10 );
        $res->{jump}    = $jump;
    }

    return $res;
}

# #
#   Spec › rule specification (everything after the chain name)
#
#   @returns    ( $rule_text, $jump_chain_or_undef )
# #

sub _spec
{
    my ( $self, $fam, $table, $spec ) = @_;

    my @s       = @{ $spec };
    my $ip      = $fam == 6 ? 'ip6' : 'ip';
    my @f;                       # fragments, in order: strings, or hashref for a limit match
    my ( $proto, $implied, $neg, $limit );
    my ( $target, $topt );

    my $take = sub
    {
        my ( $opt ) = @_;
        die "option $opt needs a value\n" unless @s;
        return shift @s;
    };

    while ( @s )
    {
        my $o = shift @s;

        if ( $o eq '!' ) { $neg = 1; next }

        my $n   = $neg;                 # '!' applies to exactly one following option
        $neg    = 0;
        my $op  = $n ? '!= ' : '';

        # -- protocol -------------------------------------------------------
        if ( $o eq '-p' or $o eq '--protocol' )
        {
            $proto = lc $take->( $o );
            $proto = 'icmpv6' if $proto eq 'ipv6-icmp';
            die "negated protocol is not supported\n" if $n;
            die "unsupported protocol [$proto]\n" unless $proto =~ /^(?:tcp|udp|icmp|icmpv6|all)$/;
            push @f, "\0PROTO" unless $proto eq 'all';
        }

        # -- modules --------------------------------------------------------
        elsif ( $o eq '-m' or $o eq '--match' )
        {
            my $m = $take->( $o );
            if    ( $m eq 'set' )                        { die "-m set (ipset) is not supported by the nftables backend yet\n" }
            elsif ( $m =~ /^(?:recent|connlimit|helper)$/ ) { die "-m $m is not supported by the nftables backend yet\n" }
            elsif ( $m !~ /^(?:tcp|udp|multiport|limit|state|conntrack|owner|hl|icmp|icmp6|comment)$/ ) { die "unsupported match module [$m]\n" }
        }
        elsif ( $o eq '--comment' )                      { $take->( $o ) }

        # -- addresses / interfaces -------------------------------------------
        elsif ( $o eq '-s' or $o eq '--source'      or $o eq '--src' ) { push @f, "$ip saddr $op" . $take->( $o ) }
        elsif ( $o eq '-d' or $o eq '--destination' or $o eq '--dst' ) { push @f, "$ip daddr $op" . $take->( $o ) }
        elsif ( $o eq '-i' or $o eq '--in-interface' )   { push @f, 'iifname ' . $op . _ifname( $take->( $o ) ) }
        elsif ( $o eq '-o' or $o eq '--out-interface' )  { push @f, 'oifname ' . $op . _ifname( $take->( $o ) ) }

        # -- ports ----------------------------------------------------------
        elsif ( $o =~ /^--(?:dport|dports|destination-port|destination-ports)$/ )
        {
            die "$o needs -p tcp or -p udp\n" unless defined $proto and $proto =~ /^(?:tcp|udp)$/;
            push @f, "$proto dport $op" . _ports( $take->( $o ) );
            $implied = 1;
        }
        elsif ( $o =~ /^--(?:sport|sports|source-port|source-ports)$/ )
        {
            die "$o needs -p tcp or -p udp\n" unless defined $proto and $proto =~ /^(?:tcp|udp)$/;
            push @f, "$proto sport $op" . _ports( $take->( $o ) );
            $implied = 1;
        }

        # -- tcp flags / icmp -------------------------------------------------
        elsif ( $o eq '--tcp-flags' )
        {
            die "--tcp-flags needs -p tcp\n" unless defined $proto and $proto eq 'tcp';
            my $mask = $take->( $o );
            my $comp = $take->( $o );
            push @f, _tcpflags( $mask, $comp, $n );
            $implied = 1;
        }
        elsif ( $o eq '--syn' )
        {
            die "--syn needs -p tcp\n" unless defined $proto and $proto eq 'tcp';
            push @f, _tcpflags( 'SYN,RST,ACK,FIN', 'SYN', $n );
            $implied = 1;
        }
        elsif ( $o eq '--icmp-type' )
        {
            die "--icmp-type needs -p icmp\n" unless defined $proto and $proto eq 'icmp';
            my $v = $take->( $o );
            die "icmp type/code form [$v] is not supported\n" if $v =~ m{/};
            push @f, "icmp type $op$v";
            $implied = 1;
        }
        elsif ( $o eq '--icmpv6-type' )
        {
            die "--icmpv6-type needs -p icmpv6\n" unless defined $proto and $proto eq 'icmpv6';
            my $v = $take->( $o );
            die "icmpv6 type/code form [$v] is not supported\n" if $v =~ m{/};
            $v = $ICMPV6_TYPE{ $v } if exists $ICMPV6_TYPE{ $v };
            push @f, "icmpv6 type $op$v";
            $implied = 1;
        }

        # -- limit ----------------------------------------------------------
        elsif ( $o eq '--limit' )
        {
            $limit = { rate => _rate( $take->( $o ) ) };
            push @f, $limit;
        }
        elsif ( $o eq '--limit-burst' )
        {
            my $b = $take->( $o );
            die "--limit-burst needs a preceding --limit\n" unless $limit;
            die "invalid --limit-burst [$b]\n" unless $b =~ /^\d+$/;
            $limit->{burst} = $b;
        }

        # -- connection state / ownership / hop limit -------------------------
        elsif ( $o eq '--state' or $o eq '--ctstate' )
        {
            my $v = lc $take->( $o );
            die "invalid state list [$v]\n" unless $v =~ /^[a-z,]+$/;
            push @f, "ct state $op$v";
        }
        elsif ( $o eq '--uid-owner' )                    { push @f, "meta skuid $op" . $take->( $o ) }
        elsif ( $o eq '--gid-owner' )                    { push @f, "meta skgid $op" . $take->( $o ) }
        elsif ( $o eq '--hl-eq' )
        {
            die "--hl-eq is only valid for IPv6\n" unless $fam == 6;
            push @f, "ip6 hoplimit $op" . $take->( $o );
        }

        # -- target ---------------------------------------------------------
        elsif ( $o eq '-j' or $o eq '--jump' )
        {
            $target = $take->( $o );
            $topt   = {};
            while ( @s )
            {
                my $to = shift @s;
                if    ( $to eq '--log-prefix' )      { $topt->{prefix}  = $take->( $to ) }
                elsif ( $to eq '--log-uid' )         { $topt->{uid}     = 1 }
                elsif ( $to eq '--reject-with' )     { $topt->{rejwith} = $take->( $to ) }
                elsif ( $to eq '--to-ports' )        { $topt->{ports}   = $take->( $to ) }
                elsif ( $to eq '--to-destination' )  { $topt->{dest}    = $take->( $to ) }
                elsif ( $to eq '--to-source' )       { $topt->{src}     = $take->( $to ) }
                else                                 { die "unsupported option [$to] for target [$target]\n" }
            }
        }
        else
        {
            die "unsupported option [$o]\n";
        }
    }

    # -- assemble -------------------------------------------------------------

    my @parts;
    foreach my $x ( @f )
    {
        if    ( ref $x eq 'HASH' )   { push @parts, _limit( $x ) }
        elsif ( $x eq "\0PROTO" )    { push @parts, "meta l4proto $proto" unless $implied }
        else                         { push @parts, $x }
    }

    push @parts, 'counter';

    my $jump;
    if ( defined $target )
    {
        my ( $verdict, $jmp ) = $self->_verdict( $fam, $table, $target, $topt );
        push @parts, $verdict;
        $jump = $jmp;
    }

    return ( join( ' ', @parts ), $jump );
}

# #
#   Spec › Verdict
#
#   @returns    ( $nft_statement, $jump_chain_or_undef )
# #

sub _verdict
{
    my ( $self, $fam, $table, $target, $t ) = @_;

    return ( 'accept' )     if $target eq 'ACCEPT';
    return ( 'drop' )       if $target eq 'DROP';
    return ( 'return' )     if $target eq 'RETURN';
    return ( 'masquerade' ) if $target eq 'MASQUERADE';
    return ( 'meta nftrace set 1' ) if $target eq 'TRACE';

    if ( $target eq 'REJECT' )
    {
        my $w = $t->{rejwith};
        return ( 'reject' ) unless defined $w;
        return ( 'reject with tcp reset' ) if $w eq 'tcp-reset';
        if ( $w =~ /^icmp6?-(.+)$/ )
        {
            return ( 'reject with ' . ( $fam == 6 ? 'icmpv6' : 'icmp' ) . " $1" );
        }
        die "unsupported --reject-with [$w]\n";
    }

    if ( $target eq 'LOG' )
    {
        my $s = 'log';
        if ( defined $t->{prefix} )
        {
            ( my $p = $t->{prefix} ) =~ s/["\\]/'/g;        # nft strings: keep the prefix quotable
            $s .= " prefix \"$p\"";
        }
        $s .= ' flags skuid' if $t->{uid};
        return ( $s );
    }

    if ( $target eq 'REDIRECT' )
    {
        return ( 'redirect' ) unless defined $t->{ports};
        ( my $p = $t->{ports} ) =~ s/:/-/;
        return ( "redirect to :$p" );
    }

    if ( $target eq 'DNAT' )
    {
        die "DNAT needs --to-destination\n" unless defined $t->{dest};
        return ( "dnat to $t->{dest}" );
    }

    if ( $target eq 'SNAT' )
    {
        die "SNAT needs --to-source\n" unless defined $t->{src};
        return ( "snat to $t->{src}" );
    }

    die "target [$target] is not supported by the nftables backend\n" if $BUILTIN_TARGET{ $target };

    # anything else is a user chain
    my $chain = $self->_nftname( $table, $target );
    return ( "jump $chain", $chain );
}

# #
#   Spec › small renderers
# #

sub _ifname
{
    my ( $name ) = @_;
    $name =~ s/\+$/*/;
    die "invalid interface name [$name]\n" if $name =~ /["\s]/;
    return "\"$name\"";
}

sub _ports
{
    my ( $v ) = @_;
    my @p = split /,/, $v;
    die "empty port list\n" unless @p;
    foreach my $p ( @p )
    {
        die "invalid port [$p]\n" unless $p =~ /^\d+(?::\d+)?$/;
        $p =~ s/:/-/;
    }
    return @p > 1 ? '{ ' . join( ', ', @p ) . ' }' : $p[0];
}

sub _flagset
{
    my ( $s ) = @_;
    return ( 'fin', 'syn', 'rst', 'psh', 'ack', 'urg' ) if $s eq 'ALL';
    return ( ) if $s eq 'NONE';
    return map { exists $TCP_FLAG{ $_ } ? $TCP_FLAG{ $_ } : die "unknown tcp flag [$_]\n" } split /,/, $s;
}

sub _tcpflags
{
    my ( $mask, $comp, $neg ) = @_;
    my @m = _flagset( $mask );
    my @c = _flagset( $comp );
    die "empty tcp flag mask\n" unless @m;

    my $rhs = @c ? '(' . join( '|', @c ) . ')' : '0x0';
    return 'tcp flags & (' . join( '|', @m ) . ') ' . ( $neg ? '!=' : '==' ) . " $rhs";
}

sub _rate
{
    my ( $v ) = @_;
    die "invalid --limit [$v]\n" unless $v =~ m{^(\d+)(?:/(\w+))?$};
    my ( $n, $u ) = ( $1, defined $2 ? lc $2 : 'second' );
    die "invalid --limit unit [$u]\n" unless exists $RATE_UNIT{ $u };
    return "$n/$RATE_UNIT{ $u }";
}

sub _limit
{
    my ( $l ) = @_;
    my $s = "limit rate $l->{rate}";
    $s .= " burst $l->{burst} packets" if defined $l->{burst};
    return $s;
}

# #
#   Model › batch mode
# #

sub in_batch { return $_[0]{batch} ? 1 : 0 }

sub begin
{
    my ( $self ) = @_;

    my %m;
    foreach my $fam ( 4, 6 )
    {
        $m{ $fam } = { chains => {}, order => [], touched => 0 };
        foreach my $c ( @FILTER_BASE ) { $self->_ensure_chain( $m{ $fam }, 'filter', $c, $c ) }
    }

    $self->{batch} = \%m;
    return;
}

sub abort
{
    my ( $self ) = @_;
    $self->{batch} = undef;
    return;
}

# get-or-create a chain in the model
sub _ensure_chain
{
    my ( $self, $m, $table, $chain, $nftchain ) = @_;

    return $m->{chains}{ $nftchain } if exists $m->{chains}{ $nftchain };

    my $c = { rules => [], policy => 'accept', base => undef, table => $table };
    $c->{base} = $BASE{ $table }{ $chain } if exists $BASE{ $table }{ $chain };

    $m->{chains}{ $nftchain } = $c;
    push @{ $m->{order} }, $nftchain;

    return $c;
}

sub _model_apply
{
    my ( $self, $t ) = @_;

    my $m       = $self->{batch}{ $t->{family} };
    my $verb    = $t->{verb};
    my $table   = $t->{table};
    my $chain   = $t->{chain};
    my $nc      = $t->{nftchain};

    $m->{touched} = 1 if $t->{family} == 6;

    return if $verb eq 'L';

    if ( $verb eq 'N' )
    {
        die "Chain already exists as a built-in chain\n" if exists $BASE{ $table }{ $chain };
        $self->_ensure_chain( $m, $table, $chain, $nc );
        return;
    }

    if ( $verb eq 'P' )
    {
        die "Cannot set a policy on a non built-in chain\n" unless exists $BASE{ $table }{ $chain };
        $self->_ensure_chain( $m, $table, $chain, $nc )->{policy} = lc $t->{policy};
        return;
    }

    if ( $verb eq 'F' )
    {
        if ( defined $chain )
        {
            die "No chain/target/match by that name.\n" unless exists $m->{chains}{ $nc };
            $m->{chains}{ $nc }{rules} = [];
        }
        else
        {
            foreach my $c ( values %{ $m->{chains} } ) { $c->{rules} = [] if $c->{table} eq $table }
        }
        return;
    }

    if ( $verb eq 'X' )
    {
        my @del = defined $chain ? ( $nc ) : grep { $m->{chains}{ $_ }{table} eq $table and !$m->{chains}{ $_ }{base} } keys %{ $m->{chains} };
        foreach my $n ( @del )
        {
            die "No chain/target/match by that name.\n" unless exists $m->{chains}{ $n };
            die "Cannot delete a built-in chain\n" if $m->{chains}{ $n }{base};
            delete $m->{chains}{ $n };
            @{ $m->{order} } = grep { $_ ne $n } @{ $m->{order} };
        }
        return;
    }

    # A / I / D
    my $c = $m->{chains}{ $nc };
    if ( !$c )
    {
        die "No chain/target/match by that name.\n" unless exists $BASE{ $table }{ $chain };
        $c = $self->_ensure_chain( $m, $table, $chain, $nc );
    }

    my $rule = { text => $t->{text}, key => $t->{key}, jump => $t->{jump} };

    if ( $verb eq 'A' )
    {
        push @{ $c->{rules} }, $rule;
    }
    elsif ( $verb eq 'I' )
    {
        my $pos = defined $t->{num} ? $t->{num} - 1 : 0;
        $pos = scalar @{ $c->{rules} } if $pos > @{ $c->{rules} };
        splice @{ $c->{rules} }, $pos, 0, $rule;
    }
    else    # D
    {
        my ( $idx ) = grep { $c->{rules}[ $_ ]{key} eq $t->{key} } 0 .. $#{ $c->{rules} };
        die "Bad rule (does a matching rule exist in that chain?)\n" unless defined $idx;
        splice @{ $c->{rules} }, $idx, 1;
    }

    return;
}

# #
#   Render › the batch model as an nft script
#
#   `add table` + `delete table` then `table { ... }` is the standard idiom
#   for "replace my table atomically": it is one transaction.
#
#   @dies   if a rule jumps to a chain that does not exist
# #

sub render
{
    my ( $self ) = @_;
    croak "render() needs a batch in progress (call begin() first)" unless $self->{batch};

    my @out;
    foreach my $fam ( 4, 6 )
    {
        my $m = $self->{batch}{ $fam };

        # do not create an IPv6 table on a host/config that does not use IPv6
        next if $fam == 6 and !$m->{touched} and !$self->{config}{IPV6};

        my $kw = $FAMILY_KW{ $fam };
        push @out, "add table $kw " . TABLE_NAME, "delete table $kw " . TABLE_NAME, "table $kw " . TABLE_NAME . " {";

        foreach my $name ( @{ $m->{order} } )
        {
            my $c = $m->{chains}{ $name };

            # nat / raw / mangle base chains are only declared when used (declaring one loads that kernel hook)
            next if $c->{table} ne 'filter' and $c->{base} and !@{ $c->{rules} } and $c->{policy} eq 'accept';

            push @out, "\tchain $name {";
            if ( $c->{base} )
            {
                my ( $type, $hook, $prio ) = @{ $c->{base} };
                my $pol = $c->{table} eq 'filter' || $c->{policy} ne 'accept' ? " policy $c->{policy};" : '';
                push @out, "\t\ttype $type hook $hook priority $prio;$pol";
            }

            foreach my $r ( @{ $c->{rules} } )
            {
                if ( defined $r->{jump} and !exists $m->{chains}{ $r->{jump} } )
                {
                    die "No chain/target/match by that name: [$r->{jump}] (referenced from $name)\n";
                }
                push @out, "\t\t$r->{text} comment \"c:$r->{key}\"";
            }
            push @out, "\t}";
        }
        push @out, "}";
    }

    return join( "\n", @out ) . "\n";
}

# #
#   Commit › load the batch atomically
#
#   @returns    list of error lines, empty on success
# #

sub commit
{
    my ( $self ) = @_;
    return ( 'nft: commit() without begin()' ) unless $self->{batch};

    my $text = eval { $self->render };
    if ( !$text )
    {
        my $e = $@; chomp $e;
        $self->{batch} = undef;
        return ( "nft: $e" );
    }

    $self->{batch} = undef;
    return $self->_apply_text( $text );
}

# #
#   Teardown › remove csf's tables (and only those)
# #

sub teardown
{
    my ( $self ) = @_;

    my @err = $self->_apply_text( "add table ip " . TABLE_NAME . "\ndelete table ip " . TABLE_NAME . "\n" );
    # ip6 may be unavailable on this kernel; that is not an error for teardown
    $self->_apply_text( "add table ip6 " . TABLE_NAME . "\ndelete table ip6 " . TABLE_NAME . "\n" );

    return @err;
}

# #
#   Execute
# #

sub _nft
{
    my ( $self, $stdin, @args ) = @_;
    return $self->_run( $stdin, $self->{config}{NFT}, @args );
}

# format nft's error output: first meaningful line prefixed "nft: ", context kept
sub _format_err
{
    my ( $self, $out ) = @_;

    my @l = grep { defined $_ and $_ ne '' } @{ $out };
    return ( 'nft: command failed with no output' ) unless @l;

    $l[0] =~ s{^\S+?:\d+:\d+(?:-\d+)?:\s*}{};
    $l[0] = "nft: $l[0]";

    return @l;
}

sub _apply_text
{
    my ( $self, $text ) = @_;

    my ( $out, $st ) = $self->_nft( $text, '-f', '-' );
    return () if defined $st and $st == 0;

    return $self->_format_err( $out );
}

# #
#   Live mode › statements for one translated rule
# #

sub _live_stmts
{
    my ( $self, $t ) = @_;

    my $kw      = $FAMILY_KW{ $t->{family} };
    my $tb      = TABLE_NAME;
    my $nc      = $t->{nftchain};
    my $table   = $t->{table};
    my $verb    = $t->{verb};
    my @pre;

    # nat / raw / mangle base chains may not exist yet; creating one is idempotent
    if ( defined $t->{chain} and $table ne 'filter' and exists $BASE{ $table }{ $t->{chain} } )
    {
        my ( $type, $hook, $prio ) = @{ $BASE{ $table }{ $t->{chain} } };
        @pre = ( "add chain $kw $tb $nc { type $type hook $hook priority $prio; }" );
    }

    if ( $verb eq 'N' ) { return ( "add chain $kw $tb $nc" ) }
    if ( $verb eq 'X' ) { die "deleting all chains is not supported in live mode\n" unless defined $nc; return ( "delete chain $kw $tb $nc" ) }
    if ( $verb eq 'F' )
    {
        return ( "flush chain $kw $tb $nc" ) if defined $nc;
        die "flushing a whole non-filter table is not supported in live mode\n" if $table ne 'filter';
        return ( "flush table $kw $tb" );
    }
    if ( $verb eq 'P' )
    {
        die "Cannot set a policy on a non built-in chain\n" unless exists $BASE{ $table }{ $t->{chain} };
        my ( $type, $hook, $prio ) = @{ $BASE{ $table }{ $t->{chain} } };
        return ( "add chain $kw $tb $nc { type $type hook $hook priority $prio; policy " . lc( $t->{policy} ) . "; }" );
    }
    if ( $verb eq 'A' ) { return ( @pre, "add rule $kw $tb $nc $t->{text} comment \"c:$t->{key}\"" ) }
    if ( $verb eq 'I' )
    {
        die "inserting at a position other than the top is not supported in live mode\n" if defined $t->{num} and $t->{num} > 1;
        return ( @pre, "insert rule $kw $tb $nc $t->{text} comment \"c:$t->{key}\"" );
    }

    die "unexpected verb [$verb]\n";
}

# find the handle of the first rule in a live chain carrying the given tag
sub _find_handle
{
    my ( $self, $fam, $nc, $key ) = @_;

    my ( $out, $st ) = $self->_nft( undef, '-a', 'list', 'chain', $FAMILY_KW{ $fam }, TABLE_NAME, $nc );
    return undef if defined $st and $st != 0;

    foreach my $l ( @{ $out } )
    {
        return $1 if $l =~ /comment "c:\Q$key\E".*#\s*handle\s+(\d+)\s*$/;
    }
    return undef;
}

# #
#   Rule › execute one iptables-syntax command
#
#   @param      int                 $line       caller's source line (for messages)
#   @param      string|arrayref     $command
#   @returns    list                            output lines; error lines start "nft:"
# #

sub rule
{
    my ( $self, $line, $command ) = @_;

    my $t = eval { $self->translate( $command ) };
    if ( !$t ) { my $e = $@; chomp $e; return ( "nft: $e" ) }

    return $self->_dispatch( $t );
}

sub _dispatch
{
    my ( $self, $t ) = @_;

    # batch mode: just record
    if ( $self->{batch} )
    {
        eval { $self->_model_apply( $t ) };
        if ( $@ ) { my $e = $@; chomp $e; return ( "nft: $e" ) }
        return ();
    }

    # live mode
    my $kw = $FAMILY_KW{ $t->{family} };

    if ( $t->{verb} eq 'L' )
    {
        my @a = defined $t->{nftchain} ? ( 'list', 'chain', $kw, TABLE_NAME, $t->{nftchain} )
              : $t->{table} eq 'filter' ? ( 'list', 'table', $kw, TABLE_NAME )
              : return ();      # the whole table is shown with the filter listing
        my ( $out, $st ) = $self->_nft( undef, @a );
        return ( defined $st and $st == 0 ) ? @{ $out } : $self->_format_err( $out );
    }

    if ( $t->{verb} eq 'D' )
    {
        my $h = $self->_find_handle( $t->{family}, $t->{nftchain}, $t->{key} );
        return ( 'nft: Bad rule (does a matching rule exist in that chain?)' ) unless defined $h;
        return $self->_apply_text( "delete rule $kw " . TABLE_NAME . " $t->{nftchain} handle $h\n" );
    }

    my @stmts = eval { $self->_live_stmts( $t ) };
    if ( $@ ) { my $e = $@; chomp $e; return ( "nft: $e" ) }

    return $self->_apply_text( join( "\n", @stmts ) . "\n" );
}

# #
#   Batched rule load (FASTSTART)
#
#   Lines arrive in iptables-restore syntax with the table split out. On
#   failure the first line is the error and the second is "Error occurred at
#   line: N" (1-based index into @$lines), the format callers already parse.
# #

sub restore_batch
{
    my ( $self, $family, $table, $lines ) = @_;

    my @stmts;
    my @src;        # statement number -> index into @$lines

    my $i = 0;
    foreach my $l ( @{ $lines } )
    {
        $i++;

        my $t = eval { $self->_translate_tokens( $family, 'filter', [ '-t', $table, _tokenize( $l ) ] ) };
        if ( !$t ) { my $e = $@; chomp $e; return ( "nft: $e", "Error occurred at line: $i" ) }

        if ( $self->{batch} )
        {
            eval { $self->_model_apply( $t ) };
            if ( $@ ) { my $e = $@; chomp $e; return ( "nft: $e", "Error occurred at line: $i" ) }
            next;
        }

        my @s;
        if ( $t->{verb} eq 'D' )
        {
            my $h = $self->_find_handle( $t->{family}, $t->{nftchain}, $t->{key} );
            return ( 'nft: Bad rule (does a matching rule exist in that chain?)', "Error occurred at line: $i" ) unless defined $h;
            @s = ( "delete rule $FAMILY_KW{ $t->{family} } " . TABLE_NAME . " $t->{nftchain} handle $h" );
        }
        else
        {
            @s = eval { $self->_live_stmts( $t ) };
            if ( $@ ) { my $e = $@; chomp $e; return ( "nft: $e", "Error occurred at line: $i" ) }
        }

        push @stmts, @s;
        push @src, ( $i ) x scalar @s;
    }

    return () if $self->{batch} or !@stmts;

    my ( $out, $st ) = $self->_nft( join( "\n", @stmts ) . "\n", '-f', '-' );
    return () if defined $st and $st == 0;

    my @e = $self->_format_err( $out );
    my $bad = '?';
    foreach my $l ( @{ $out } )
    {
        if ( $l =~ m{^\S+?:(\d+):\d+} ) { $bad = $src[ $1 - 1 ] // '?'; last }
    }

    return ( $e[0], "Error occurred at line: $bad" );
}

# #
#   Persistence › nft list table / nft -f
# #

sub can_save { return $_[0]->available }

sub save
{
    my ( $self, $family ) = @_;

    my ( $out, $st ) = $self->_nft( undef, 'list', 'table', $FAMILY_KW{ $family }, TABLE_NAME );
    return ( defined $st and $st == 0 ) ? @{ $out } : ();
}

sub restore
{
    my ( $self, $family, $lines ) = @_;

    my $kw   = $FAMILY_KW{ $family };
    my $text = "add table $kw " . TABLE_NAME . "\ndelete table $kw " . TABLE_NAME . "\n" . join( "\n", @{ $lines } ) . "\n";

    return $self->_apply_text( $text );
}

# #
#   Liveness
# #

sub loaded_cmd
{
    my ( $self ) = @_;
    return "$self->{config}{NFT} list chain ip " . TABLE_NAME . " LOCALINPUT";
}

sub loaded_state
{
    my ( $self, @out ) = @_;

    foreach my $l ( @out )
    {
        return 'loaded' if defined $l and $l =~ /^\s*chain LOCALINPUT\b/;
    }
    return 'missing';
}

# #
#   Sets › ipset replacement is Phase 3. These two are safe no-ops so that
#   code asking "can I save sets?" gets a clean "no".
# #

sub set_available { return 0 }
sub set_save      { return () }

# #
#   Everything not implemented yet fails loudly
# #

for my $method ( ConfigServer::Firewall::Base->interface )
{
    no strict 'refs';
    next if defined &{ __PACKAGE__ . "::$method" };

    *{ __PACKAGE__ . "::$method" } = sub
    {
        croak "nftables backend: $method() is not implemented yet (native sets arrive in Phase 3)";
    };
}

1;
