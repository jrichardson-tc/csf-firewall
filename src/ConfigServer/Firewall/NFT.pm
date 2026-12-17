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
#   nftables backend (PHASE 3: translator, atomic apply, native sets).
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
#   Sets (replaces ipset)
#       Every ipset becomes a named nft set inside the same table, declared as
#       `type ipv4_addr` / `ipv6_addr` with `flags interval` (what hash:net was).
#       callers keep sending the ipset-restore dialect ("add -exist cc_us
#       1.2.3.0/24"); this backend parses that closed grammar.
#         - batch mode: sets live in the model and are loaded, with their
#           elements, in the same atomic transaction as the rules.
#         - live mode: set_add/set_del are single element operations.
#         - ipset has no nft counterpart for `swap`: set_swap copies the
#           elements and deletes the source in ONE transaction, so readers
#           still see either the old list or the new one.
#       nft rejects overlapping intervals (ipset did not), so elements are
#       merged to a canonical non-overlapping list before they are loaded.
#
#   Connection limits (-m connlimit --connlimit-above N, used by CONNLIMIT)
#       Each such rule gets its own dynamic set keyed on the source address,
#       and the match becomes `add @connlimit_<hash> { ip saddr ct count over N }`.
#       One set per rule because iptables counts per rule (so "22;8" and "80;50"
#       do not share a count). The set name is a hash of the rule's other
#       matches, so the same rule always maps to the same set. Only
#       --connlimit-above on the source address is supported (all csf emits).
#
#   Recent lists (-m recent), used by PORTKNOCKING and PORTFLOOD
#       --set / --rcheck / --update / --remove on a list become a dynamic set with
#       `flags dynamic,timeout` named recent_<list>; the timeout is the --seconds
#       the list is checked with (all checks of one list must agree). The list
#       entry IS the "seen within --seconds" test, so these are exact.
#       --update with --hitcount (PORTFLOOD) cannot be a list: it becomes a
#       per-source token bucket (`update @rhits_<list> { ip saddr limit rate over
#       C/S burst C-1 }`), which admits C hits and refills at C per S seconds; the
#       entry lives until the source has been quiet for S seconds. Close to, but not the same as,
#       xt_recent's sliding window (see docs/nftables/04-phase4-native-features.md).
#
#   FTP helper (-j CT --helper ftp, -m helper --helper ftp)
#       a `ct helper` object csf_ftp, `ct helper set` in chains CT_PREROUTING /
#       CT_OUTPUT, and `ct helper "ftp"` as the match. Those chains run at priority
#       -199, NOT at the raw priority the iptables rule lives at: nft's
#       `ct helper set` needs the conntrack entry, which only exists after the
#       conntrack hook (-200); in the raw chains it silently does nothing.
#
#   Not supported: -m recent --rdest/--mask/--rttl/--reap, other connlimit forms.
# #

package ConfigServer::Firewall::NFT;

use strict;
use warnings;
use Carp qw( croak );
use Digest::SHA qw( sha1_hex );
use Socket qw( inet_pton inet_ntop AF_INET AF_INET6 );
use parent 'ConfigServer::Firewall::Base';

our $VERSION = '0.3.0';

sub name        { return 'nft' }
sub label       { return 'nftables' }
sub implemented { return 1 }

use constant TABLE_NAME => 'csf';
use constant CONNLIMIT_SIZE => 1048576;   # entries (source addresses) per connlimit set. A source is only in the set
                                           # while it has live connections, so conntrack (nf_conntrack_max, per network
                                           # namespace) bounds it; the cap is above the kernel's defaults so the set does
                                           # not fill first (a full set does not limit new sources). Above 65535 the kernel
                                           # uses its growable hash: no memory until entries arrive (at 65535 it
                                           # preallocates about 2 MB per set)
use constant RECENT_SIZE    => 65535;     # entries per recent_/rhits_ set (PORTKNOCKING, PORTFLOOD); xt_recent keeps 100

my %FAMILY_KW = ( 4 => 'ip', 6 => 'ip6' );

# What the kernel says when an added interval overlaps an element already in the set.
# Measured on AlmaLinux 10.3 (kernel 6.12, nft 1.1.5): "interval overlaps with an existing one".
# "File exists" is what older kernels/nft versions are expected to say, so both are accepted.
my $OVERLAP_RE = qr/File exists|interval overlaps|conflicting intervals/i;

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
    # `-t raw ... -j CT --helper X` lives here instead of in the raw chains. iptables' CT target creates its
    # own conntrack template, so it works at raw priority; nft's `ct helper set` needs the conntrack entry to
    # exist, which is only true after the conntrack hook (-200). Checked on a real kernel (AlmaLinux 10.3):
    # nothing is admitted at -300 or -200, the FTP data connection is admitted from -199 on.
    ct =>
    {
        PREROUTING  => [ 'filter',  'prerouting',   -199 ],
        OUTPUT      => [ 'filter',  'output',       -199 ],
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
#                   sets        names of the sets the rule refers to
#                   dyn         the dynamic sets / objects the rule needs: list of
#                               { name kind (connlimit|recent|rhits|helper) seconds list type proto }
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
        my ( $text, $jump, $sets, $dyn ) = $self->_spec( $fam, $table, \@spec );
        $res->{sets}    = $sets;
        $res->{dyn}     = $dyn;
        $res->{text}    = $text;
        $res->{key}     = substr( sha1_hex( $text ), 0, 10 );
        $res->{jump}    = $jump;

        # a helper assignment must run after conntrack: move it from the raw chain to the ct chain
        if ( $table eq 'raw' and defined $chain and exists $BASE{ct}{ $chain } and grep { $_->{kind} eq 'helper' } @{ $dyn } )
        {
            $res->{table}    = 'ct';
            $res->{nftchain} = $self->_nftname( 'ct', $chain );
        }
    }

    return $res;
}

# #
#   Spec › rule specification (everything after the chain name)
#
#   @returns    ( $rule_text, $jump_chain_or_undef, \@sets_referenced, \@dynamic_specs )
# #

sub _spec
{
    my ( $self, $fam, $table, $spec ) = @_;

    my @s       = @{ $spec };
    my $ip      = $fam == 6 ? 'ip6' : 'ip';
    my @f;                       # fragments, in order: strings, or hashref for a limit match
    my ( $proto, $implied, $neg, $limit );
    my ( $target, $topt );
    my @sets;                    # sets this rule refers to
    my @dyn;                     # dynamic sets / objects this rule needs created
    my $rec;                     # the -m recent match being collected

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
            if ( $m eq 'recent' )
            {
                die "only one -m recent per rule is supported\n" if $rec;
                $rec = {};
                push @f, { recent => $rec };        # filled in by the options that follow, resolved at assembly
            }
            elsif ( $m !~ /^(?:tcp|udp|multiport|limit|state|conntrack|owner|hl|icmp|icmp6|comment|set|connlimit|helper)$/ ) { die "unsupported match module [$m]\n" }
        }
        elsif ( $o eq '--comment' )                      { $take->( $o ) }

        # -- set membership (-m set --match-set NAME src|dst) ------------------
        elsif ( $o eq '--match-set' )
        {
            my $set = $take->( $o );
            my $dir = $take->( $o );
            die "unsupported set name [$set]\n" unless $set =~ /^\w+$/;
            die "unsupported --match-set direction [$dir] (only src or dst)\n" unless $dir =~ /^(?:src|dst)$/;
            push @f, "$ip " . ( $dir eq 'src' ? 'saddr' : 'daddr' ) . " $op\@$set";
            push @sets, $set;
        }

        # -- recent lists (-m recent) ------------------------------------------
        elsif ( $o =~ /^--(?:set|rcheck|update|remove)$/ )
        {
            die "$o needs -m recent\n" unless $rec;
            die "-m recent takes only one of --set, --rcheck, --update, --remove\n" if $rec->{action};
            $rec->{action} = substr( $o, 2 );
            $rec->{neg}    = $n;
        }
        elsif ( $o eq '--name' )     { die "--name needs -m recent\n" unless $rec; $rec->{name} = $take->( $o ) }
        elsif ( $o eq '--seconds' )
        {
            die "--seconds needs -m recent\n" unless $rec;
            my $v = $take->( $o );
            die "invalid --seconds [$v]\n" unless $v =~ /^\d+$/ and $v > 0;
            $rec->{seconds} = $v;
        }
        elsif ( $o eq '--hitcount' )
        {
            die "--hitcount needs -m recent\n" unless $rec;
            my $v = $take->( $o );
            die "invalid --hitcount [$v]\n" unless $v =~ /^\d+$/ and $v > 0;
            $rec->{hitcount} = $v;
        }
        elsif ( $o eq '--rsource' )  { }                 # the default
        elsif ( $o =~ /^--(?:rdest|mask|rttl|reap)$/ ) { die "$o is not supported by the nftables backend (-m recent only on the source address)\n" }

        # -- conntrack helper match (-m helper --helper ftp) --------------------
        elsif ( $o eq '--helper' )
        {
            my $h = $take->( $o );
            die "invalid helper name [$h]\n" unless $h =~ /^[\w-]+$/;
            push @f, "ct helper $op\"$h\"";
        }

        # -- connection limit (-m connlimit --connlimit-above N) ---------------
        elsif ( $o eq '--connlimit-above' )
        {
            my $cnt = $take->( $o );
            die "invalid --connlimit-above [$cnt]\n" unless $cnt =~ /^\d+$/;
            die "negated --connlimit-above is not supported\n" if $n;
            push @f, { connlimit => $cnt };         # named once the rest of the rule is known
        }
        elsif ( $o eq '--connlimit-saddr' )              { }     # the default
        elsif ( $o =~ /^--connlimit-(?:upto|mask|daddr)$/ )
        {
            die "$o is not supported by the nftables backend (only --connlimit-above N per source address)\n";
        }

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
            if ( $v =~ /(?:^|,)(?:dnat|snat)(?:,|$)/ )
            {
                # DNAT and SNAT are conntrack statuses, not states: nft has `ct status dnat`. Only the one-value, non-negated
                # form is translated (the use is "was this connection DNATed", e.g. a Docker published port)
                die "state list [$v] mixes DNAT/SNAT with connection states, or lists more than one\n" unless $v =~ /^(?:dnat|snat)$/;
                die "! with --ctstate DNAT/SNAT is not supported\n" if $op ne '';
                push @f, "ct status $v";
            }
            else
            {
                push @f, "ct state $op$v";
            }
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
                elsif ( $to eq '--helper' and $target eq 'CT' ) { $topt->{helper} = $take->( $to ) }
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
        if    ( ref $x eq 'HASH' and exists $x->{connlimit} )
        {
            # one set per rule (iptables counts per rule); named by what precedes it, so it is stable
            my $name = 'connlimit_' . substr( sha1_hex( join( '|', $fam, @parts, $x->{connlimit} ) ), 0, 8 );
            push @parts, "add \@$name { $ip saddr ct count over $x->{connlimit} }";
            push @sets, $name;
            push @dyn, { name => $name, kind => 'connlimit' } unless grep { $_->{name} eq $name } @dyn;
        }
        elsif ( ref $x eq 'HASH' and exists $x->{recent} )
        {
            my $r    = $x->{recent};
            my $act  = $r->{action} // die "-m recent needs one of --set, --rcheck, --update or --remove\n";
            my $list = defined $r->{name} ? $r->{name} : 'DEFAULT';
            my $sec  = $r->{seconds};
            my $set  = "recent_$list";

            die "unsupported recent list name [$list]\n" unless $list =~ /^\w+$/;
            die "-m recent --$act needs --seconds\n" if $act =~ /^(?:rcheck|update)$/ and !defined $sec;
            die "negation is only supported with --rcheck\n" if $r->{neg} and $act ne 'rcheck';
            die "--hitcount is only supported with --update\n" if defined $r->{hitcount} and $act ne 'update';

            push @dyn, { name => $set, kind => 'recent', seconds => $sec, list => $list };

            if ( defined $r->{hitcount} )
            {
                # no list can count hits in a window: use a per-source token bucket (see the header comment)
                my ( $rate, $burst ) = _hit_rate( $r->{hitcount}, $sec );
                my $meter = "rhits_$list";
                push @dyn, { name => $meter, kind => 'rhits', seconds => $sec, list => $list };
                if ( defined $burst )
                {
                    # update, not add: update refreshes the entry's timeout on every packet, so a source that keeps flooding keeps its
                    # (empty) bucket. With add the entry expired --seconds after it was made and the source got a full burst
                    # again: 1.9x the rate under a sustained flood (tests/kernel/nft-load.pl)
                    push @parts, "update \@$meter { $ip saddr limit rate over $rate burst $burst packets }";
                    push @sets, $meter;
                }
                # hitcount 1: the packet itself is already the first hit, so the match is unconditional
            }
            else
            {
                push @sets, $set;
                if    ( $act eq 'set' )    { push @parts, "update \@$set { $ip saddr }" }
                elsif ( $act eq 'rcheck' ) { push @parts, "$ip saddr " . ( $r->{neg} ? '!= ' : '' ) . "\@$set" }
                elsif ( $act eq 'update' ) { push @parts, "$ip saddr \@$set update \@$set { $ip saddr }" }
                else                       { push @parts, "$ip saddr \@$set delete \@$set { $ip saddr }" }
            }
        }
        elsif ( ref $x eq 'HASH' )   { push @parts, _limit( $x ) }
        elsif ( $x eq "\0PROTO" )    { push @parts, "meta l4proto $proto" unless $implied }
        else                         { push @parts, $x }
    }

    push @parts, 'counter';

    my $jump;
    if ( defined $target and $target eq 'CT' )
    {
        my $h = $topt->{helper};
        die "-j CT needs --helper NAME (the only form csf uses)\n" unless defined $h;
        die "invalid helper name [$h]\n" unless $h =~ /^[a-z0-9]+$/;
        die "-j CT --helper needs -p tcp or -p udp\n" unless defined $proto and $proto =~ /^(?:tcp|udp)$/;
        my $obj = "csf_$h";
        push @dyn, { name => $obj, kind => 'helper', type => $h, proto => $proto };
        push @sets, $obj;
        push @parts, "ct helper set \"$obj\"";
    }
    elsif ( defined $target )
    {
        my ( $verdict, $jmp ) = $self->_verdict( $fam, $table, $target, $topt );
        push @parts, $verdict;
        $jump = $jmp;
    }

    return ( join( ' ', @parts ), $jump, \@sets, \@dyn );
}

# #
#   Spec › hitcount -> token bucket
#
#   iptables: "block the Cth NEW packet from a source within S seconds".
#   nft limit: a bucket of `burst` packets that refills at `rate` (measured on a
#   real kernel: exactly `burst` packets pass before the first refusal, and the
#   refill is the configured rate). So burst = C-1 and rate = C per S seconds.
#   nft only knows second/minute/hour/day/week as units and whole numbers, so
#   the smallest unit that gives a rate of at least 10 is used (rounding error
#   <= 5%); a rate that low in weeks is clamped to at least 1.
#   burst must be at least 1: C = 1 means every packet is over the limit.
#
#   @returns    ( "60/hour", 4 ) or ( undef, undef ) for C = 1
# #

sub _hit_rate
{
    my ( $count, $seconds ) = @_;

    my $burst = $count - 1;
    return ( undef, undef ) if $burst < 1;

    foreach my $u ( [ second => 1 ], [ minute => 60 ], [ hour => 3600 ], [ day => 86400 ], [ week => 604800 ] )
    {
        my $v = $count * $u->[1] / $seconds;
        next unless $v >= 10 or $u->[0] eq 'week';

        my $r = int( $v + 0.5 );
        $r = 1 if $r < 1;
        return ( "$r/$u->[0]", $burst );
    }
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
        $m{ $fam } = { chains => {}, order => [], touched => 0, sets => {}, setorder => [] };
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
            foreach my $c ( values %{ $m->{chains} } ) { $c->{rules} = [] if $c->{table} eq $table or ( $table eq 'raw' and $c->{table} eq 'ct' ) }
        }
        return;
    }

    if ( $verb eq 'X' )
    {
        my @del = defined $chain ? ( $nc ) : grep { ( $m->{chains}{ $_ }{table} eq $table or ( $table eq 'raw' and $m->{chains}{ $_ }{table} eq 'ct' ) ) and !$m->{chains}{ $_ }{base} } keys %{ $m->{chains} };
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

    my $rule = { text => $t->{text}, key => $t->{key}, jump => $t->{jump}, sets => $t->{sets} || [] };

    foreach my $d ( @{ $t->{dyn} || [] } )
    {
        my $have = $m->{sets}{ $d->{name} };
        if ( !$have )
        {
            $m->{sets}{ $d->{name} } = { %{ $d }, elems => {} };
            push @{ $m->{setorder} }, $d->{name};
            next;
        }

        # a recent list is sized by the --seconds it is checked with; every check must agree
        if ( defined $d->{seconds} )
        {
            die "recent list [$d->{list}] is used with different --seconds ($have->{seconds} and $d->{seconds}); one list needs one timeout\n"
                if defined $have->{seconds} and $have->{seconds} != $d->{seconds};
            $have->{seconds} = $d->{seconds};
        }
    }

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

        # sets first: a rule can only refer to a set that is declared above it
        foreach my $sname ( @{ $m->{setorder} } )
        {
            if ( defined $m->{sets}{ $sname }{kind} ) { push @out, $self->_render_dyn( $fam, $m->{sets}{ $sname } ) }
            else { push @out, $self->_render_set( $fam, $sname, [ values %{ $m->{sets}{ $sname }{elems} } ] ) }
        }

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
                foreach my $sn ( @{ $r->{sets} || [] } )
                {
                    die "Set [$sn] does not exist (referenced from chain $name)\n" unless exists $m->{sets}{ $sn };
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
    # a rule that needs a counter set / recent list / helper object creates it first (`add` is idempotent)
    if ( $verb =~ /^[AI]$/ )
    {
        push @pre, $self->_dyn_stmt( $t->{family}, $_ ) foreach @{ $t->{dyn} || [] };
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
              : $t->{table} eq 'filter' ? ( '-t', 'list', 'table', $kw, TABLE_NAME )      # -t: no set elements, those can be 100k+ lines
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
    my ( $self, $family, %opt ) = @_;

    # terse => 1 leaves out set elements (for listings); persistence keeps them
    my ( $out, $st ) = $self->_nft( undef, ( $opt{terse} ? ( '-t' ) : () ), 'list', 'table', $FAMILY_KW{ $family }, TABLE_NAME );
    return () unless defined $st and $st == 0;

    return _drop_dynamic_state( @{ $out } );
}

# The contents of the connlimit counters, recent lists and hit meters are flow state, not
# configuration: they must not be written to a saved ruleset (they would be stale after a restart;
# a port-knocking entry or a flood counter must not survive a reboot). Keeps each set's
# declaration, drops its `elements = { ... }` block.
sub _drop_dynamic_state
{
    my @in = @_;
    my @out;
    my ( $in_set, $skip, $depth ) = ( 0, 0, 0 );

    foreach my $l ( @in )
    {
        if ( $skip )
        {
            $depth += ( () = $l =~ /\{/g ) - ( () = $l =~ /\}/g );
            $skip = 0 if $depth <= 0;
            next;
        }

        if ( $l =~ /^\s*set\s+((?:connlimit|recent|rhits)_\w+)\s*\{/ ) { $in_set = 1 }
        elsif ( $in_set and $l =~ /^\s*\}\s*$/ )      { $in_set = 0 }
        elsif ( $in_set and $l =~ /^\s*elements\s*=\s*\{/ )
        {
            $depth = ( () = $l =~ /\{/g ) - ( () = $l =~ /\}/g );
            $skip  = 1 if $depth > 0;
            next;
        }

        push @out, $l;
    }

    return @out;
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
#   Sets
#
#   Persistence: set elements are part of `nft list table`, so save()/restore()
#   already carry them. set_available/set_save therefore stay "nothing to do";
#   csf's separate ipset save file is not used with this backend.
# #

sub set_available { return 0 }
sub set_save      { return () }

# #
#   Sets › element helpers (pure functions, no tool calls)
#
#   An element is anything ipset accepted in a hash:net set: an address, a
#   CIDR network, and (extra) an a-b range. They are held as [ start, end ]
#   pairs of packed big-endian addresses so that the byte-wise `cmp` is the
#   numeric order for IPv4 and IPv6 alike.
# #

sub _set_family { return $_[0] =~ /_6/ ? 6 : 4 }

sub _parse_elem
{
    my ( $fam, $text ) = @_;

    return unless defined $text;
    ( my $e = $text ) =~ s/^\s+|\s+$//g;

    my $af   = $fam == 6 ? AF_INET6 : AF_INET;
    my $bits = $fam == 6 ? 128 : 32;

    if ( $e =~ m{^([^/\s]+)/(\d{1,3})$} )
    {
        my ( $a, $len ) = ( inet_pton( $af, $1 ), $2 );
        return if !defined $a or $len > $bits;
        my $mask = pack( 'B*', ( '1' x $len ) . ( '0' x ( $bits - $len ) ) );
        return [ $a & $mask, $a | ( ~$mask ) ];
    }

    if ( $e =~ m{^([^-\s]+)-([^-\s]+)$} )
    {
        my ( $a, $b ) = ( inet_pton( $af, $1 ), inet_pton( $af, $2 ) );
        return if !defined $a or !defined $b or $a gt $b;
        return [ $a, $b ];
    }

    my $a = inet_pton( $af, $e );
    return unless defined $a;
    return [ $a, $a ];
}

# packed address + 1, undef on overflow
sub _succ
{
    my @o = unpack 'C*', $_[0];
    for ( my $i = $#o; $i >= 0; $i-- )
    {
        if ( $o[ $i ] < 255 ) { $o[ $i ]++; return pack 'C*', @o }
        $o[ $i ] = 0;
    }
    return undef;
}

# sort and fuse overlapping or touching ranges
sub _merge_ranges
{
    my @in = sort { $a->[0] cmp $b->[0] or $a->[1] cmp $b->[1] } @_;
    my @out;

    foreach my $r ( @in )
    {
        if ( @out )
        {
            my $cur = $out[-1];
            my $next = $r->[0] le $cur->[1] ? 1 : do { my $n = _succ( $cur->[1] ); defined $n and $r->[0] eq $n };
            if ( $next )
            {
                $cur->[1] = $r->[1] if $r->[1] gt $cur->[1];
                next;
            }
        }
        push @out, [ @{ $r } ];
    }

    return @out;
}

# [ start, end ] -> "1.2.3.0/24" | "1.2.3.4" | "1.2.3.4-1.2.3.9"
sub _fmt_range
{
    my ( $fam, $r ) = @_;
    my $af = $fam == 6 ? AF_INET6 : AF_INET;
    my ( $s, $e ) = @{ $r };

    return inet_ntop( $af, $s ) if $s eq $e;

    my ( $sb, $eb ) = ( unpack( 'B*', $s ), unpack( 'B*', $e ) );
    my $p = 0;
    $p++ while substr( $sb, $p, 1 ) eq substr( $eb, $p, 1 );

    if ( substr( $sb, $p ) =~ /^0+$/ and substr( $eb, $p ) =~ /^1+$/ )
    {
        return inet_ntop( $af, $s ) . "/$p";
    }

    return inet_ntop( $af, $s ) . '-' . inet_ntop( $af, $e );
}

sub _elem_key { return unpack( 'H*', $_[0][0] ) . '-' . unpack( 'H*', $_[0][1] ) }

# element list text of `nft list set` output -> ranges
sub _parse_set_listing
{
    my ( $fam, @lines ) = @_;

    my $t = join( ' ', @lines );
    my @r;
    if ( $t =~ /elements\s*=\s*\{(.*?)\}/s )
    {
        foreach my $x ( split /,/, $1 )
        {
            my $r = _parse_elem( $fam, $x );
            push @r, $r if $r;
        }
    }
    return @r;
}

# the closed grammar csf feeds ipset:  add [-exist] SET ELEM | create [-exist] SET ...
# @returns ( \@ops, @errors )   ops are [ verb, set, elem ]
sub _parse_set_lines
{
    my ( @lines ) = @_;
    my ( @ops, @err );

    foreach my $l ( @lines )
    {
        next unless defined $l;
        $l =~ s/^\s+|\s+$//g;
        next if $l eq '';

        my @w = split ' ', $l;
        my $verb = shift @w;
        shift @w if @w and $w[0] eq '-exist';

        if ( $verb eq 'add' and @w == 2 )          { push @ops, [ 'add', $w[0], $w[1] ] }
        elsif ( $verb eq 'create' and @w >= 1 )    { push @ops, [ 'create', $w[0], undef ] }
        else                                       { push @err, "nft: unsupported set command [$l]" }
    }

    return ( \@ops, @err );
}

# #
#   Sets › render one set for a script
# #

sub _set_type { return $_[0] == 6 ? 'ipv6_addr' : 'ipv4_addr' }

sub _render_set
{
    my ( $self, $fam, $name, $elems ) = @_;

    my @el = map { _fmt_range( $fam, $_ ) } _merge_ranges( @{ $elems } );

    my @out = ( "\tset $name {", "\t\ttype " . _set_type( $fam ), "\t\tflags interval" );
    if ( @el )
    {
        my @rows;
        push @rows, join( ', ', splice( @el, 0, 8 ) ) while @el;
        push @out, "\t\telements = { " . join( ",\n\t\t\t", @rows ) . " }";
    }
    push @out, "\t}";

    return @out;
}

# #
#   Sets › batch mode (the model)
# #

# Dynamic sets and objects that rules need, by kind:
#   connlimit   per-source connection counters of one connlimit rule (`flags dynamic,timeout`
#               is rejected by the kernel together with ct count, checked on Alma 10)
#   recent      a -m recent list: entries expire after the list's --seconds
#   rhits       the per-source token buckets that stand in for --hitcount
#   helper      a `ct helper` object
# These hold connection/flow state, never configuration: save() leaves their contents out.

sub _is_dynamic_name { return $_[0] =~ /^(?:connlimit|recent|rhits)_/ ? 1 : 0 }

# the block that declares one of them, inside `table ... {`
sub _render_dyn
{
    my ( $self, $fam, $spec ) = @_;
    my ( $name, $kind ) = ( $spec->{name}, $spec->{kind} );
    my $type = $fam == 6 ? 'ipv6_addr' : 'ipv4_addr';

    if ( $kind eq 'helper' )
    {
        return ( "\tct helper $name {", "\t\ttype \"$spec->{type}\" protocol $spec->{proto}", "\t\tl3proto " . ( $fam == 6 ? 'ip6' : 'ip' ), "\t}" );
    }

    return ( "\tset $name {", "\t\ttype $type", "\t\tsize " . CONNLIMIT_SIZE, "\t\tflags dynamic", "\t}" ) if $kind eq 'connlimit';

    die "recent list [$spec->{list}] is never checked with --seconds, so its timeout cannot be set\n" unless defined $spec->{seconds};
    return ( "\tset $name {", "\t\ttype $type", "\t\tsize " . RECENT_SIZE, "\t\tflags dynamic,timeout", "\t\ttimeout $spec->{seconds}s", "\t}" );
}

# the single statement that creates one of them live (idempotent `add`)
sub _dyn_stmt
{
    my ( $self, $fam, $spec ) = @_;
    my ( $name, $kind ) = ( $spec->{name}, $spec->{kind} );
    my $kw   = $FAMILY_KW{ $fam };
    my $type = $fam == 6 ? 'ipv6_addr' : 'ipv4_addr';

    return "add ct helper $kw " . TABLE_NAME . " $name { type \"$spec->{type}\" protocol $spec->{proto}; l3proto " . ( $fam == 6 ? 'ip6' : 'ip' ) . "; }" if $kind eq 'helper';
    return "add set $kw " . TABLE_NAME . " $name { type $type; size " . CONNLIMIT_SIZE . "; flags dynamic; }" if $kind eq 'connlimit';

    die "recent list [$spec->{list}] needs --seconds to be created\n" unless defined $spec->{seconds};
    return "add set $kw " . TABLE_NAME . " $name { type $type; size " . RECENT_SIZE . "; flags dynamic,timeout; timeout $spec->{seconds}s; }";
}

sub _bset
{
    my ( $self, $name ) = @_;

    my $fam = _set_family( $name );
    my $m   = $self->{batch}{ $fam };
    $m->{touched} = 1 if $fam == 6;

    return ( $fam, $m, $m->{sets}{ $name } );
}

sub _batch_create
{
    my ( $self, $name ) = @_;

    my ( $fam, $m, $set ) = $self->_bset( $name );
    unless ( $set )
    {
        $m->{sets}{ $name } = { elems => {} };
        push @{ $m->{setorder} }, $name;
    }
    return;
}

sub _batch_add
{
    my ( $self, $name, $text ) = @_;

    my ( $fam, $m, $set ) = $self->_bset( $name );
    return "nft: The set with the given name does not exist: $name" unless $set;

    my $r = _parse_elem( $fam, $text );
    return "nft: Syntax error: cannot parse element [$text] for set $name" unless $r;

    $set->{elems}{ _elem_key( $r ) } = $r;
    return '';
}

# #
#   Sets › live mode
# #

sub _set_stmt_create
{
    my ( $self, $name ) = @_;
    my $fam = _set_family( $name );
    return "add set $FAMILY_KW{ $fam } " . TABLE_NAME . " $name { type " . _set_type( $fam ) . "; flags interval; }";
}

# read a live set's elements -> ( \@ranges, $error )
sub _set_read
{
    my ( $self, $name ) = @_;

    my $fam = _set_family( $name );
    my ( $out, $st ) = $self->_nft( undef, 'list', 'set', $FAMILY_KW{ $fam }, TABLE_NAME, $name );
    return ( undef, join( "\n", $self->_format_err( $out ) ) ) unless defined $st and $st == 0;

    return ( [ _parse_set_listing( $fam, @{ $out } ) ], '' );
}

# add ranges to a live set. nft refuses an element that overlaps one already
# there (ipset allowed it), so on that error the set is rebuilt from the union.
sub _set_add_ranges
{
    my ( $self, $name, @ranges ) = @_;
    return '' unless @ranges;

    my $fam  = _set_family( $name );
    my $kw   = $FAMILY_KW{ $fam };
    my @el   = map { _fmt_range( $fam, $_ ) } _merge_ranges( @ranges );

    my @err = $self->_apply_text( "add element $kw " . TABLE_NAME . " $name { " . join( ', ', @el ) . " }\n" );
    return '' unless @err;
    return join( "\n", @err ) unless join( "\n", @err ) =~ $OVERLAP_RE;

    my ( $cur, $e ) = $self->_set_read( $name );
    return $e if $e;

    @el = map { _fmt_range( $fam, $_ ) } _merge_ranges( @{ $cur }, @ranges );
    @err = $self->_apply_text( "flush set $kw " . TABLE_NAME . " $name\nadd element $kw " . TABLE_NAME . " $name { " . join( ', ', @el ) . " }\n" );

    return join( "\n", @err );
}

# #
#   Sets › interface
# #

sub set_create
{
    my ( $self, $name ) = @_;

    if ( $self->{batch} ) { $self->_batch_create( $name ); return '' }

    return join( "\n", $self->_apply_text( $self->_set_stmt_create( $name ) . "\n" ) );
}

sub set_load
{
    my ( $self, $lines, %opt ) = @_;

    my @lines = @{ $lines };
    unshift @lines, "create -exist $opt{create_set}" if defined $opt{create_set};

    my ( $ops, @perr ) = _parse_set_lines( @lines );
    my @errs = @perr;

    # batch mode: straight into the model
    if ( $self->{batch} )
    {
        foreach my $op ( @{ $ops } )
        {
            my ( $verb, $name, $elem ) = @{ $op };
            if ( $verb eq 'create' ) { $self->_batch_create( $name ); next }
            my $e = $self->_batch_add( $name, $elem );
            push @errs, $e if $e;
        }
        return join( "\n", @errs[ 0 .. ( $#errs > 4 ? 4 : $#errs ) ] );
    }

    # live mode: creates, then one add per set, all in one transaction
    my ( @create, %add, @order );
    foreach my $op ( @{ $ops } )
    {
        my ( $verb, $name, $elem ) = @{ $op };
        if ( $verb eq 'create' ) { push @create, $name; next }

        my $r = _parse_elem( _set_family( $name ), $elem );
        if ( !$r ) { push @errs, "nft: Syntax error: cannot parse element [$elem] for set $name"; next }
        push @order, $name unless exists $add{ $name };
        push @{ $add{ $name } }, $r;
    }

    my @stmts = map { $self->_set_stmt_create( $_ ) } @create;
    foreach my $name ( @order )
    {
        my $fam = _set_family( $name );
        push @stmts, "add element $FAMILY_KW{ $fam } " . TABLE_NAME . " $name { " . join( ', ', map { _fmt_range( $fam, $_ ) } _merge_ranges( @{ $add{ $name } } ) ) . " }";
    }

    if ( @stmts )
    {
        my @err = $self->_apply_text( join( "\n", @stmts ) . "\n" );
        if ( @err and join( "\n", @err ) =~ $OVERLAP_RE )
        {
            # an overlap with elements already in a set: redo it set by set with the union
            my @e2;
            foreach my $name ( @create ) { push @e2, $self->_apply_text( $self->_set_stmt_create( $name ) . "\n" ) }
            foreach my $name ( @order )  { my $e = $self->_set_add_ranges( $name, @{ $add{ $name } } ); push @e2, $e if $e }
            @err = @e2;
        }
        push @errs, @err;
    }

    return join( "\n", @errs[ 0 .. ( $#errs > 4 ? 4 : $#errs ) ] );
}

sub set_add
{
    my ( $self, $name, $elem ) = @_;

    if ( $self->{batch} ) { return $self->_batch_add( $name, $elem ) }

    my $r = _parse_elem( _set_family( $name ), $elem );
    return "nft: Syntax error: cannot parse element [$elem] for set $name" unless $r;

    return $self->_set_add_ranges( $name, $r );
}

sub set_del
{
    my ( $self, $name, $elem ) = @_;

    my $fam = _set_family( $name );
    my $r   = _parse_elem( $fam, $elem );
    return "nft: Syntax error: cannot parse element [$elem] for set $name" unless $r;

    if ( $self->{batch} )
    {
        my ( undef, undef, $set ) = $self->_bset( $name );
        return "nft: The set with the given name does not exist: $name" unless $set;
        return "nft: Element cannot be deleted from the set: it's not added ($elem)" unless delete $set->{elems}{ _elem_key( $r ) };
        return '';
    }

    return join( "\n", $self->_apply_text( "delete element $FAMILY_KW{ $fam } " . TABLE_NAME . " $name { " . _fmt_range( $fam, $r ) . " }\n" ) );
}

sub set_flush
{
    my ( $self, $name ) = @_;

    if ( $self->{batch} )
    {
        my ( undef, undef, $set ) = $self->_bset( $name );
        return "nft: The set with the given name does not exist: $name" unless $set;
        $set->{elems} = {};
        return '';
    }

    return join( "\n", $self->_apply_text( "flush set $FAMILY_KW{ _set_family( $name ) } " . TABLE_NAME . " $name\n" ) );
}

# #
#   Sets › swap
#
#   ipset swapped two sets. nftables cannot, so $to takes over the contents of
#   $from and $from is deleted, in a single transaction: a packet is checked
#   against either the whole old list or the whole new one, never a mixture.
#
#   @returns    ( $swap_error, $flush_error, $destroy_error ) like ipset's three steps
# #

sub set_swap
{
    my ( $self, $from, $to ) = @_;

    my $fam = _set_family( $to );

    if ( $self->{batch} )
    {
        my ( undef, $m, $f ) = $self->_bset( $from );
        my ( undef, undef, $t ) = $self->_bset( $to );
        return ( "nft: The set with the given name does not exist: " . ( $f ? $to : $from ), '', '' ) unless $f and $t;

        $t->{elems} = $f->{elems};
        delete $m->{sets}{ $from };
        @{ $m->{setorder} } = grep { $_ ne $from } @{ $m->{setorder} };
        return ( '', '', '' );
    }

    my $kw = $FAMILY_KW{ $fam };
    my ( $cur, $e ) = $self->_set_read( $from );
    return ( $e, '', '' ) if $e;

    my @stmts = ( "flush set $kw " . TABLE_NAME . " $to" );
    push @stmts, "add element $kw " . TABLE_NAME . " $to { " . join( ', ', map { _fmt_range( $fam, $_ ) } _merge_ranges( @{ $cur } ) ) . " }" if @{ $cur };
    push @stmts, "delete set $kw " . TABLE_NAME . " $from";

    return ( join( "\n", $self->_apply_text( join( "\n", @stmts ) . "\n" ) ), '', '' );
}

# #
#   Sets › find
#
#   Which sets contain this address? (csf -g)
#
#   @returns    list of set names
# #

sub set_find
{
    my ( $self, $ip ) = @_;

    my $fam = $ip =~ /:/ ? 6 : 4;
    my $kw  = $FAMILY_KW{ $fam };

    my ( $out, $st ) = $self->_nft( undef, '-t', 'list', 'table', $kw, TABLE_NAME );
    return () unless defined $st and $st == 0;

    my @hits;
    foreach my $l ( @{ $out } )
    {
        next unless $l =~ /^\s*set\s+(\w+)\s*\{/;
        my $name = $1;
        next if _is_dynamic_name( $name );      # flow state (counters, recent lists), not address lists

        my ( undef, $s ) = $self->_nft( undef, 'get', 'element', $kw, TABLE_NAME, $name, "{ $ip }" );
        push @hits, $name if defined $s and $s == 0;
    }

    return sort @hits;
}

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
