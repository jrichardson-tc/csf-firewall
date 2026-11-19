#!/usr/bin/env perl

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
#   Test › ConfigServer::Firewall::NFT
#
#   Covers the iptables -> nft translator, batch mode (begin/commit), live mode,
#   restore_batch, persistence and teardown. No root, no kernel: every nft call goes
#   through an injected runner.
#
#   Everything the backend renders is ALSO fed to the real `nft -c` parser when nft is
#   installed. Unprivileged, nft parses the script and then stops at the kernel step
#   ("cache initialization failed" / "Operation not permitted"), so this catches every
#   grammar error but cannot catch kernel/type errors; those need a real AlmaLinux run.
#
#   USAGE (from the repo root):
#       prove -Isrc -v tests/NFT.t
# #

use strict;
use warnings;
use FindBin;
use File::Temp qw( tempdir );
use Test::More;

use lib "$FindBin::Bin/../src";

use ConfigServer::Firewall;

my %CFG =
(
    FIREWALL_BACKEND    => 'nft',
    NFT                 => '/usr/sbin/nft',
    IPTABLES            => '/sbin/iptables',
    IP6TABLES           => '/sbin/ip6tables',
    IPV6                => 0,
);

my @ORACLE;     # every nft script the tests produced, for the parser pass at the end

sub make_runner
{
    my ( $calls, @replies ) = @_;
    return sub
    {
        my ( $argv, $stdin ) = @_;
        push @{ $calls }, { argv => [ @{ $argv } ], stdin => $stdin };
        push @ORACLE, $stdin if defined $stdin and ${ $argv }[1] eq '-f';
        my $r = shift @replies;
        return $r ? @{ $r } : ( [], 0 );
    };
}

sub nft
{
    my ( $cfg, @replies ) = @_;
    my @calls;
    my $fw = ConfigServer::Firewall->new( { %CFG, %{ $cfg || {} } }, runner => make_runner( \@calls, @replies ) );
    return ( $fw, \@calls );
}

sub tr_text
{
    my ( $fw, $cmd ) = @_;
    my $t = eval { $fw->translate( $cmd ) };
    return $t ? $t->{text} : "ERR: $@";
}

my ( $fw ) = nft();

# #
#   Translator › table of cases
# #

my @CASES =
(
    # name                      iptables command                                                                       expected nft text
    [ 'accept on lo',           '/sbin/iptables -A INPUT -i lo -j ACCEPT',                                              'iifname "lo" counter accept' ],
    [ 'not lo',                 '/sbin/iptables -A INPUT ! -i lo -j ACCEPT',                                            'iifname != "lo" counter accept' ],
    [ 'out iface',              '/sbin/iptables -A OUTPUT -o eth0 -j ACCEPT',                                           'oifname "eth0" counter accept' ],
    [ 'wildcard iface',         '/sbin/iptables -A INPUT -i eth+ -j ACCEPT',                                            'iifname "eth*" counter accept' ],
    [ 'src',                    '/sbin/iptables -A DENYIN -s 1.2.3.4 -j DROP',                                          'ip saddr 1.2.3.4 counter drop' ],
    [ 'src cidr',               '/sbin/iptables -A DENYIN -s 10.0.0.0/8 -j DROP',                                       'ip saddr 10.0.0.0/8 counter drop' ],
    [ 'dst',                    '/sbin/iptables -A DENYOUT -d 1.2.3.4 -j DROP',                                         'ip daddr 1.2.3.4 counter drop' ],
    [ 'src long opt',           '/sbin/iptables -A DENYIN --source 1.2.3.4 -j DROP',                                    'ip saddr 1.2.3.4 counter drop' ],
    [ 'v6 src',                 '/sbin/ip6tables -A DENYIN -s 2001:db8::/32 -j DROP',                                   'ip6 saddr 2001:db8::/32 counter drop' ],
    [ 'dport',                  '/sbin/iptables -A INPUT -p tcp --dport 22 -j ACCEPT',                                  'tcp dport 22 counter accept' ],
    [ 'sport',                  '/sbin/iptables -A OUTPUT -p udp --sport 53 -j ACCEPT',                                 'udp sport 53 counter accept' ],
    [ 'dport range',            '/sbin/iptables -A INPUT -p tcp --dport 32768:61000 -j ACCEPT',                         'tcp dport 32768-61000 counter accept' ],
    [ 'dport range 0:1023',     '/sbin/iptables -A LOGDROPIN -p tcp --dport 0:1023 -j DROP',                            'tcp dport 0-1023 counter drop' ],
    [ 'multiport',              '/sbin/iptables -A LOCALINPUT -p tcp -m multiport --dport 22,80,3000:3100 -j ACCEPT',   'tcp dport { 22, 80, 3000-3100 } counter accept' ],
    [ 'multiport dports',       '/sbin/iptables -A X -p udp -m multiport --dports 53,123 -j ACCEPT',                    'udp dport { 53, 123 } counter accept' ],
    [ 'multiport single',       '/sbin/iptables -A X -p tcp -m multiport --dports 25 -j ACCEPT',                        'tcp dport 25 counter accept' ],
    [ 'negated dport',          '/sbin/iptables -A X -p tcp ! --dport 22 -j DROP',                                      'tcp dport != 22 counter drop' ],
    [ 'proto only tcp',         '/sbin/iptables -A X -p tcp -j DROP',                                                   'meta l4proto tcp counter drop' ],
    [ 'proto only udp',         '/sbin/iptables -A X -p udp -j DROP',                                                   'meta l4proto udp counter drop' ],
    [ 'proto icmp',             '/sbin/iptables -A X -p icmp -j ACCEPT',                                                'meta l4proto icmp counter accept' ],
    [ 'proto icmpv6',           '/sbin/ip6tables -A X -p icmpv6 -j ACCEPT',                                             'meta l4proto icmpv6 counter accept' ],
    [ 'proto all',              '/sbin/iptables -A X -p all -j DROP',                                                   'counter drop' ],
    [ '-m tcp is a no-op',      '/sbin/iptables -A INPUT -p tcp -m tcp --dport 80 -j ACCEPT',                           'tcp dport 80 counter accept' ],
    [ 'icmp type',              '/sbin/iptables -A INPUT -p icmp --icmp-type echo-request -j ACCEPT',                   'icmp type echo-request counter accept' ],
    [ 'icmpv6 type plain',      '/sbin/ip6tables -A INPUT -p icmpv6 --icmpv6-type echo-request -j ACCEPT',              'icmpv6 type echo-request counter accept' ],
    [ 'icmpv6 neighbor-sol',    '/sbin/ip6tables -A INPUT -p icmpv6 --icmpv6-type neighbor-solicitation -j ACCEPT',     'icmpv6 type nd-neighbor-solicit counter accept' ],
    [ 'icmpv6 neighbor-adv',    '/sbin/ip6tables -A INPUT -p icmpv6 --icmpv6-type neighbor-advertisement -j ACCEPT',    'icmpv6 type nd-neighbor-advert counter accept' ],
    [ 'icmpv6 router-adv',      '/sbin/ip6tables -A INPUT -p icmpv6 --icmpv6-type router-advertisement -j ACCEPT',      'icmpv6 type nd-router-advert counter accept' ],
    [ 'icmpv6 redirect',        '/sbin/ip6tables -A INPUT -p icmpv6 --icmpv6-type redirect -j ACCEPT',                  'icmpv6 type nd-redirect counter accept' ],
    [ 'hop limit',              '/sbin/ip6tables -A INPUT -p icmpv6 --icmpv6-type redirect -m hl --hl-eq 255 -j ACCEPT','icmpv6 type nd-redirect ip6 hoplimit 255 counter accept' ],
    [ 'state',                  '/sbin/iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT',               'ct state established,related counter accept' ],
    [ 'conntrack',              '/sbin/iptables -A INPUT -m conntrack --ctstate NEW -j ACCEPT',                         'ct state new counter accept' ],
    [ 'state invalid',          '/sbin/iptables -A INVALID -m state --state INVALID -j INVDROP',                        'ct state invalid counter jump INVDROP' ],
    [ 'tcp flags ALL NONE',     '/sbin/iptables -A INVALID -p tcp --tcp-flags ALL NONE -j INVDROP',                     'tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 counter jump INVDROP' ],
    [ 'tcp flags ALL ALL',      '/sbin/iptables -A INVALID -p tcp --tcp-flags ALL ALL -j INVDROP',                      'tcp flags & (fin|syn|rst|psh|ack|urg) == (fin|syn|rst|psh|ack|urg) counter jump INVDROP' ],
    [ 'tcp flags SYN,FIN',      '/sbin/iptables -A INVALID -p tcp --tcp-flags SYN,FIN SYN,FIN -j INVDROP',              'tcp flags & (syn|fin) == (syn|fin) counter jump INVDROP' ],
    [ 'tcp flags ACK,FIN FIN',  '/sbin/iptables -A INVALID -p tcp --tcp-flags ACK,FIN FIN -j INVDROP',                  'tcp flags & (ack|fin) == (fin) counter jump INVDROP' ],
    [ '--syn',                  '/sbin/iptables -A X -p tcp --syn -j ACCEPT',                                           'tcp flags & (syn|rst|ack|fin) == (syn) counter accept' ],
    [ '! --syn',                '/sbin/iptables -A INVALID -p tcp ! --syn -m state --state NEW -j INVDROP',             'tcp flags & (syn|rst|ack|fin) != (syn) ct state new counter jump INVDROP' ],
    [ 'limit /m burst',         '/sbin/iptables -A X -m limit --limit 30/m --limit-burst 5 -j ACCEPT',                  'limit rate 30/minute burst 5 packets counter accept' ],
    [ 'limit /s no burst',      '/sbin/iptables -A X -m limit --limit 100/s -j RETURN',                                 'limit rate 100/second counter return' ],
    [ 'limit /h',               '/sbin/iptables -A X -m limit --limit 5/h -j ACCEPT',                                   'limit rate 5/hour counter accept' ],
    [ 'limit /day long unit',   '/sbin/iptables -A X -m limit --limit 5/day -j ACCEPT',                                 'limit rate 5/day counter accept' ],
    [ 'limit no unit',          '/sbin/iptables -A X -m limit --limit 7 -j ACCEPT',                                     'limit rate 7/second counter accept' ],
    [ 'uid owner',              '/sbin/iptables -A OUTPUT -p tcp -m owner --uid-owner 0 -j ACCEPT',                     'meta l4proto tcp meta skuid 0 counter accept' ],
    [ 'gid owner',              '/sbin/iptables -A OUTPUT -m owner --gid-owner 12 -j ACCEPT',                           'meta skgid 12 counter accept' ],
    [ 'jump to chain',          '/sbin/iptables -A LOCALINPUT -i eth0 -j ALLOWIN',                                      'iifname "eth0" counter jump ALLOWIN' ],
    [ 'return',                 '/sbin/iptables -A X -j RETURN',                                                        'counter return' ],
    [ 'no target (counter)',    '/sbin/iptables -A X -p tcp',                                                           'meta l4proto tcp counter' ],
    [ 'reject',                 '/sbin/iptables -A LOGDROPOUT -j REJECT',                                               'counter reject' ],
    [ 'reject tcp-reset',       '/sbin/iptables -A CONNLIMIT -p tcp -j REJECT --reject-with tcp-reset',                 'meta l4proto tcp counter reject with tcp reset' ],
    [ 'reject icmp v4',         '/sbin/iptables -A X -j REJECT --reject-with icmp-port-unreachable',                    'counter reject with icmp port-unreachable' ],
    [ 'reject icmp v6',         '/sbin/ip6tables -A X -j REJECT --reject-with icmp6-port-unreachable',                  'counter reject with icmpv6 port-unreachable' ],
    [ 'log',                    q{/sbin/iptables -A X -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *TCP_IN Blocked* '},
                                                                                                                        'limit rate 30/minute burst 5 packets counter log prefix "Firewall: *TCP_IN Blocked* "' ],
    [ 'log uid',                q{/sbin/iptables -A X -p tcp -j LOG --log-uid --log-prefix 'Firewall: *TCP_OUT Blocked* '},
                                                                                                                        'meta l4proto tcp counter log prefix "Firewall: *TCP_OUT Blocked* " flags skuid' ],
    [ 'log, quote in prefix',   q{/sbin/iptables -A X -j LOG --log-prefix 'a"b'},                                       q{counter log prefix "a'b"} ],
    [ 'redirect',               '/sbin/iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-ports 8080',    'tcp dport 80 counter redirect to :8080' ],
    [ 'redirect no ports',      '/sbin/iptables -t nat -I OUTPUT -p tcp -m multiport --dports 25,587 -j REDIRECT',      'tcp dport { 25, 587 } counter redirect' ],
    [ 'dnat',                   '/sbin/iptables -t nat -A PREROUTING -p tcp -d 1.1.1.1 --dport 80 -j DNAT --to-destination 2.2.2.2:8080', 'ip daddr 1.1.1.1 tcp dport 80 counter dnat to 2.2.2.2:8080' ],
    [ 'snat',                   '/sbin/iptables -t nat -A POSTROUTING -p tcp -d 1.1.1.1 -j SNAT --to-source 3.3.3.3',   'meta l4proto tcp ip daddr 1.1.1.1 counter snat to 3.3.3.3' ],
    [ 'masquerade',             '/sbin/iptables -t nat -A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE',     'ip saddr 172.17.0.0/16 oifname != "docker0" counter masquerade' ],
    [ 'trace',                  '/sbin/iptables -t raw -I PREROUTING -p tcp --syn --source 5.6.7.8 -j TRACE',           'tcp flags & (syn|rst|ack|fin) == (syn) ip saddr 5.6.7.8 counter meta nftrace set 1' ],
    [ 'ignored: --wait -v',     '/sbin/iptables --wait -v -A INPUT -j ACCEPT',                                          'counter accept' ],
    [ 'backslash escape',       q{/sbin/iptables -A X -m comment --comment PK\_x -j ACCEPT},                            'counter accept' ],
);

foreach my $c ( @CASES )
{
    my ( $name, $cmd, $want ) = @{ $c };
    is( tr_text( $fw, $cmd ), $want, "translate: $name" );
}

# argv form (lfd passes arrays) must translate the same as the string form, including a prefix with spaces
is( tr_text( $fw, [ '/sbin/iptables', '-A', 'X', '-j', 'LOG', '--log-prefix', 'Firewall: *Port Flood* ' ] ),
    'counter log prefix "Firewall: *Port Flood* "', 'translate: argv array form keeps a prefix containing spaces' );

# #
#   Translator › chain names and tables
# #

subtest 'translator › chain / table mapping' => sub
{
    my $t = $fw->translate( '/sbin/iptables -A INPUT -j ACCEPT' );
    is_deeply( [ @{ $t }{ qw( family table verb chain nftchain ) } ], [ 4, 'filter', 'A', 'INPUT', 'INPUT' ], 'filter chain keeps its name' );

    $t = $fw->translate( '/sbin/iptables -t nat -A PREROUTING -j ACCEPT' );
    is( $t->{nftchain}, 'NAT_PREROUTING', 'nat chains are prefixed' );

    $t = $fw->translate( '/sbin/iptables -t raw -A OUTPUT -j ACCEPT' );
    is( $t->{nftchain}, 'RAW_OUTPUT', 'raw OUTPUT does not collide with filter OUTPUT' );

    $t = $fw->translate( '/sbin/iptables -t nat -N DOCKER' );
    is( $t->{nftchain}, 'NAT_DOCKER', 'user chains in nat are prefixed' );

    $t = $fw->translate( '/sbin/iptables -t nat -A PREROUTING -j DOCKER' );
    is( $t->{jump}, 'NAT_DOCKER', 'a jump inside nat targets the nat-prefixed chain' );

    $t = $fw->translate( '/sbin/ip6tables -A INPUT -j ACCEPT' );
    is( $t->{family}, 6, 'ip6tables binary selects family 6' );

    $t = $fw->translate( '/sbin/iptables -I INPUT 3 -j ACCEPT' );
    is( $t->{num}, 3, '-I position is captured' );

    $t = $fw->translate( '/sbin/iptables -v --policy INPUT DROP' );
    is_deeply( [ @{ $t }{ qw( verb chain policy ) } ], [ 'P', 'INPUT', 'DROP' ], '--policy' );

    $t = $fw->translate( '/sbin/iptables -t nat --flush' );
    is_deeply( [ $t->{verb}, $t->{table}, $t->{chain} ], [ 'F', 'nat', undef ], 'flush with no chain' );

    $t = $fw->translate( '/sbin/iptables --wait -v -L LOCALINPUT -n' );
    is_deeply( [ $t->{verb}, $t->{chain} ], [ 'L', 'LOCALINPUT' ], '-L with a chain and trailing -n' );

    $t = $fw->translate( '/sbin/iptables -v -L -n --line-numbers' );
    is_deeply( [ $t->{verb}, $t->{chain} ], [ 'L', undef ], '-L with no chain' );
};

subtest 'translator › the delete key does not depend on option order' => sub
{
    my $a = $fw->translate( '/sbin/iptables -A DENYIN -s 1.2.3.4 -p tcp --dport 22 -j DROP' );
    my $b = $fw->translate( '/sbin/iptables -D DENYIN -p tcp --dport 22 -s 1.2.3.4 -j DROP' );
    isnt( $a->{text}, $b->{text}, 'different order renders differently...' );
    my $c = $fw->translate( '/sbin/iptables --wait -v -D DENYIN -s 1.2.3.4 -p tcp --dport 22 -j DROP' );
    is( $c->{text}, $a->{text}, '...but the same spec (as csf builds add and delete from one template) gives the same key' );
    is( $c->{key},  $a->{key},  'same key' );
    like( $a->{key}, qr/^[0-9a-f]{10}$/, 'key is 10 hex chars' );
};

# #
#   Translator › things that must fail clearly
# #

subtest 'translator › unsupported input fails with a message, never silently' => sub
{
    my %bad =
    (
        '-m set --match-set x src'                  => qr/-m set \(ipset\) is not supported/,
        '-m recent --set --name x'                  => qr/-m recent is not supported/,
        '-m connlimit --connlimit-above 5'          => qr/-m connlimit is not supported/,
        '-m helper --helper ftp'                    => qr/-m helper is not supported/,
        '-m bogus'                                  => qr/unsupported match module \[bogus\]/,
        '--bogus-option'                            => qr/unsupported option \[--bogus-option\]/,
        '-p sctp'                                   => qr/unsupported protocol \[sctp\]/,
        '! -p tcp'                                  => qr/negated protocol/,
        '--dport 22'                                => qr/needs -p tcp or -p udp/,
        '-p icmp --dport 22'                        => qr/needs -p tcp or -p udp/,
        '-p udp --tcp-flags ALL ALL'                => qr/needs -p tcp/,
        '-p icmp --icmp-type 3/4'                   => qr{type/code form},
        '-m limit --limit-burst 5'                  => qr/needs a preceding --limit/,
        '-m limit --limit x'                        => qr/invalid --limit/,
        '-p tcp --dport 22x'                        => qr/invalid port/,
        '-j TARPIT'                                 => qr/target \[TARPIT\] is not supported/,
        '-j CT --helper ftp'                        => qr/unsupported option \[--helper\] for target \[CT\]/,
        '-j DNAT'                                   => qr/DNAT needs --to-destination/,
        '-j REJECT --reject-with bogus'             => qr/unsupported --reject-with/,
        '-j LOG --log-level 4'                      => qr/unsupported option \[--log-level\]/,
        '--hl-eq 255'                               => qr/only valid for IPv6/,
        '-p tcp --dport'                            => qr/needs a value/,
    );

    foreach my $spec ( sort keys %bad )
    {
        my $r = tr_text( $fw, "/sbin/iptables -A X $spec" );
        like( $r, $bad{ $spec }, "rejects [$spec]" );
    }

    eval { $fw->translate( '/sbin/iptables -D X 3' ) };
    like( $@, qr/by number is not supported/, 'delete by rule number' );

    eval { $fw->translate( '/sbin/iptables -t bogus -A X -j DROP' ) };
    like( $@, qr/unsupported table \[bogus\]/, 'unknown table' );

    eval { $fw->translate( '/sbin/iptables -j DROP' ) };
    like( $@, qr/no iptables command found/, 'no verb' );

    eval { $fw->translate( '' ) };
    like( $@, qr/empty command/, 'empty' );
};

# #
#   rule() never dies, it returns "nft:" lines
# #

subtest 'rule() › errors are returned, not thrown' => sub
{
    my ( $f, $calls ) = nft();
    my @r = $f->rule( 1, '/sbin/iptables -A X -m set --match-set a src -j DROP' );
    like( $r[0], qr/^nft: -m set \(ipset\) is not supported/, 'error line is prefixed "nft:"' );
    is( scalar @{ $calls }, 0, 'nothing was sent to nft' );
};

# #
#   Batch mode
# #

subtest 'batch › collect, render, commit atomically' => sub
{
    my ( $f, $calls ) = nft();
    $f->begin;
    ok( $f->in_batch, 'in batch after begin()' );

    my @steps =
    (
        '/sbin/iptables -N LOCALINPUT',
        '/sbin/iptables -N ALLOWIN',
        '/sbin/iptables -N DENYIN',
        '/sbin/iptables -A ALLOWIN -s 1.2.3.4 -j ACCEPT',
        '/sbin/iptables -A DENYIN -s 5.6.7.8 -j DROP',
        '/sbin/iptables -A LOCALINPUT -j ALLOWIN',
        '/sbin/iptables -A LOCALINPUT -j DENYIN',
        '/sbin/iptables -A INPUT -p tcp --dport 22 -j ACCEPT',
        '/sbin/iptables -I INPUT -i lo -j ACCEPT',
        '/sbin/iptables -I INPUT -j LOCALINPUT',
        '/sbin/iptables --policy INPUT DROP',
    );
    foreach my $s ( @steps ) { is_deeply( [ $f->rule( 1, $s ) ], [], "recorded: $s" ) }
    is( scalar @{ $calls }, 0, 'nothing reaches nft before commit()' );

    my $text = $f->render;

    like( $text, qr/^add table ip csf\ndelete table ip csf\ntable ip csf \{\n/, 'replace-my-table idiom, so the swap is one transaction' );
    unlike( $text, qr/ip6 csf/, 'no ip6 table when IPV6 is off and nothing touched it' );
    like( $text, qr/chain INPUT \{\n\t\ttype filter hook input priority 0; policy drop;\n\t\tcounter jump LOCALINPUT comment "c:[0-9a-f]{10}"\n\t\tiifname "lo" counter accept comment/, '-I puts rules first, in the order inserted; policy applied' );
    like( $text, qr/tcp dport 22 counter accept comment "c:[0-9a-f]{10}"\n\t\}/, '-A appends' );
    like( $text, qr/chain OUTPUT \{\n\t\ttype filter hook output priority 0; policy accept;/, 'untouched filter base chains are still declared, with explicit policy' );
    like( $text, qr/chain FORWARD \{/, 'FORWARD declared' );
    like( $text, qr/chain ALLOWIN \{\n\t\tip saddr 1\.2\.3\.4 counter accept/, 'user chain with its rule' );
    unlike( $text, qr/NAT_|RAW_|MANGLE_/, 'nat/raw/mangle base chains are not declared when unused' );

    my @e = $f->commit;
    is_deeply( \@e, [], 'commit succeeds' );
    ok( !$f->in_batch, 'batch is over after commit()' );
    is( scalar @{ $calls }, 1, 'exactly ONE nft invocation for the whole ruleset' );
    is_deeply( $calls->[0]{argv}, [ '/usr/sbin/nft', '-f', '-' ], 'nft -f -' );
    is( $calls->[0]{stdin}, $text, 'the rendered script is what is loaded' );
};

subtest 'batch › IPv6 table, nat/raw chains' => sub
{
    my ( $f ) = nft( { IPV6 => 1 } );
    $f->begin;
    $f->rule( 1, '/sbin/ip6tables -A INPUT -j ACCEPT' );
    $f->rule( 1, '/sbin/iptables -t nat -N DOCKER' );
    $f->rule( 1, '/sbin/iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-ports 8080' );
    $f->rule( 1, '/sbin/iptables -t nat -A PREROUTING -j DOCKER' );
    $f->rule( 1, '/sbin/iptables -t raw -I PREROUTING -p tcp --syn --source 5.6.7.8 -j TRACE' );
    my $text = $f->render;

    like( $text, qr/table ip6 csf \{/, 'ip6 table present when IPV6 is on' );
    like( $text, qr/chain NAT_PREROUTING \{\n\t\ttype nat hook prerouting priority -100;\n/, 'nat base chain declared once used, no policy line' );
    like( $text, qr/chain NAT_DOCKER \{/, 'user chain in nat' );
    like( $text, qr/jump NAT_DOCKER/, 'jump inside nat' );
    like( $text, qr/chain RAW_PREROUTING \{\n\t\ttype filter hook prerouting priority -300;/, 'raw base chain' );

    # an IPv6-only touch is enough even with IPV6 off
    my ( $g ) = nft();
    $g->begin; $g->rule( 1, '/sbin/ip6tables -A INPUT -j ACCEPT' );
    like( $g->render, qr/table ip6 csf/, 'a v6 rule forces the ip6 table' );
};

subtest 'batch › -D, -F, -X, policy' => sub
{
    my ( $f ) = nft();
    $f->begin;
    $f->rule( 1, '/sbin/iptables -N A' );
    $f->rule( 1, '/sbin/iptables -A A -s 1.1.1.1 -j DROP' );
    $f->rule( 1, '/sbin/iptables -A A -s 2.2.2.2 -j DROP' );
    $f->rule( 1, '/sbin/iptables -A A -s 1.1.1.1 -j DROP' );
    is_deeply( [ $f->rule( 1, '/sbin/iptables -D A -s 1.1.1.1 -j DROP' ) ], [], '-D removes the FIRST match only (iptables semantics)' );
    my $t = $f->render;
    is( scalar( () = $t =~ /ip saddr 1\.1\.1\.1/g ), 1, 'one duplicate left' );
    like( $t, qr/ip saddr 2\.2\.2\.2 .*\n.*ip saddr 1\.1\.1\.1/, 'and it is the later one' );

    like( ( $f->rule( 1, '/sbin/iptables -D A -s 9.9.9.9 -j DROP' ) )[0], qr/^nft: Bad rule/, '-D of a rule that is not there' );

    $f->rule( 1, '/sbin/iptables -F A' );
    unlike( $f->render, qr/ip saddr/, '-F empties the chain' );
    like( ( $f->rule( 1, '/sbin/iptables -F NOPE' ) )[0], qr/^nft: No chain\/target\/match by that name/, '-F of a missing chain' );

    $f->rule( 1, '/sbin/iptables -X A' );
    unlike( $f->render, qr/chain A \{/, '-X removes the chain' );
    like( ( $f->rule( 1, '/sbin/iptables -X INPUT' ) )[0], qr/^nft: Cannot delete a built-in chain/, 'cannot delete a built-in chain' );
    like( ( $f->rule( 1, '/sbin/iptables -N INPUT' ) )[0], qr/^nft: Chain already exists as a built-in/, 'cannot -N a built-in' );

    like( ( $f->rule( 1, '/sbin/iptables -A MISSING -j DROP' ) )[0], qr/^nft: No chain\/target\/match by that name/, 'append to a chain that was never created' );
    like( ( $f->rule( 1, '/sbin/iptables --policy NOPE DROP' ) )[0], qr/^nft: Cannot set a policy on a non built-in chain/, 'policy on a user chain' );

    like( ( $f->rule( 1, '/sbin/iptables -L -n' ) )[0] // 'none', qr/^none$/, '-L in batch mode is a no-op' );
};

subtest 'batch › commit refuses a ruleset with a dangling jump, and failure leaves no half state' => sub
{
    my ( $f, $calls ) = nft();
    $f->begin;
    $f->rule( 1, '/sbin/iptables -A INPUT -j NOSUCHCHAIN' );
    my @e = $f->commit;
    like( $e[0], qr/^nft: No chain\/target\/match by that name: \[NOSUCHCHAIN\]/, 'dangling jump reported before anything is sent' );
    is( scalar @{ $calls }, 0, 'nft was never called' );
    ok( !$f->in_batch, 'batch is closed' );

    my @none = $f->commit;
    like( $none[0], qr/commit\(\) without begin/, 'commit without begin' );
};

subtest 'batch › a kernel-side failure is reported with nft\'s message' => sub
{
    my ( $f ) = nft( {}, [ [ '/dev/stdin:12:3-40: Error: Could not process rule: No such file or directory', "\t\ttcp dport 22 counter accept", '                   ^^^^^^^^' ], 1 ] );
    $f->begin;
    $f->rule( 1, '/sbin/iptables -A INPUT -p tcp --dport 22 -j ACCEPT' );
    my @e = $f->commit;
    is( $e[0], 'nft: Error: Could not process rule: No such file or directory', 'first line: prefixed, file:line noise removed' );
    is( scalar @e, 3, 'context lines are kept' );
};

subtest 'batch › abort discards' => sub
{
    my ( $f, $calls ) = nft();
    $f->begin; $f->rule( 1, '/sbin/iptables -A INPUT -j DROP' ); $f->abort;
    ok( !$f->in_batch, 'not in batch' );
    is( scalar @{ $calls }, 0, 'nothing sent' );
};

# #
#   Live mode
# #

subtest 'live › add / insert send one tagged statement' => sub
{
    my ( $f, $calls ) = nft();
    is_deeply( [ $f->rule( 1, '/sbin/iptables -I DENYIN -s 1.2.3.4 -j DROP' ) ], [], 'insert ok' );
    is_deeply( $calls->[0]{argv}, [ '/usr/sbin/nft', '-f', '-' ], 'via nft -f - (no shell quoting problems)' );
    like( $calls->[0]{stdin}, qr/^insert rule ip csf DENYIN ip saddr 1\.2\.3\.4 counter drop comment "c:[0-9a-f]{10}"\n$/, 'insert rule + tag' );

    $f->rule( 1, '/sbin/ip6tables -A DENYIN -s 2001:db8::1 -j DROP' );
    like( $calls->[1]{stdin}, qr/^add rule ip6 csf DENYIN ip6 saddr 2001:db8::1 counter drop comment "c:/, 'append, ip6 family' );

    $f->rule( 1, '/sbin/iptables -t nat -I PREROUTING -p tcp --dport 80 -j REDIRECT --to-ports 8080' );
    like( $calls->[2]{stdin}, qr/^add chain ip csf NAT_PREROUTING \{ type nat hook prerouting priority -100; \}\ninsert rule ip csf NAT_PREROUTING tcp dport 80 counter redirect to :8080 comment/, 'nat base chain is (idempotently) created in the same transaction' );

    like( ( $f->rule( 1, '/sbin/iptables -I INPUT 5 -j DROP' ) )[0], qr/^nft: inserting at a position other than the top/, 'positional insert unsupported live' );
};

subtest 'live › chains, flush, policy' => sub
{
    my ( $f, $calls ) = nft();
    $f->rule( 1, '/sbin/iptables -N NEWBLOCK' );
    $f->rule( 1, '/sbin/iptables -F NEWBLOCK' );
    $f->rule( 1, '/sbin/iptables -X NEWBLOCK' );
    $f->rule( 1, '/sbin/iptables --policy INPUT ACCEPT' );
    $f->rule( 1, '/sbin/iptables --flush' );
    is_deeply( [ map { $_->{stdin} } @{ $calls } ],
        [
            "add chain ip csf NEWBLOCK\n",
            "flush chain ip csf NEWBLOCK\n",
            "delete chain ip csf NEWBLOCK\n",
            "add chain ip csf INPUT { type filter hook input priority 0; policy accept; }\n",
            "flush table ip csf\n",
        ], 'statements' );
    like( ( $f->rule( 1, '/sbin/iptables -t nat --flush' ) )[0], qr/flushing a whole non-filter table/, 'cannot flush a whole nat table live' );
    like( ( $f->rule( 1, '/sbin/iptables -X' ) )[0], qr/deleting all chains is not supported/, 'cannot -X everything live' );
};

subtest 'live › delete finds the rule by its tag' => sub
{
    my ( $probe ) = nft();
    my $t = $probe->translate( '/sbin/iptables -D DENYIN -s 1.2.3.4 -j DROP' );

    my @listing =
    (
        'table ip csf {',
        "\tchain DENYIN {",
        "\t\tip saddr 9.9.9.9 counter packets 0 bytes 0 drop comment \"c:aaaaaaaaaa\" # handle 4",
        "\t\tip saddr 1.2.3.4 counter packets 3 bytes 180 drop comment \"c:$t->{key}\" # handle 17",
        "\t}", '}',
    );

    my ( $f, $calls ) = nft( {}, [ \@listing, 0 ], [ [], 0 ] );
    is_deeply( [ $f->rule( 1, '/sbin/iptables -D DENYIN -s 1.2.3.4 -j DROP' ) ], [], 'delete ok' );
    is_deeply( $calls->[0]{argv}, [ '/usr/sbin/nft', '-a', 'list', 'chain', 'ip', 'csf', 'DENYIN' ], 'lists the chain with handles' );
    is( $calls->[1]{stdin}, "delete rule ip csf DENYIN handle 17\n", 'deletes exactly that handle' );

    ( $f, $calls ) = nft( {}, [ [ 'table ip csf {', "\tchain DENYIN {", "\t}", '}' ], 0 ] );
    like( ( $f->rule( 1, '/sbin/iptables -D DENYIN -s 1.2.3.4 -j DROP' ) )[0], qr/^nft: Bad rule \(does a matching rule exist/, 'no such rule' );
    is( scalar @{ $calls }, 1, 'and no delete was attempted' );

    ( $f, $calls ) = nft( {}, [ [ 'Error: No such file or directory' ], 1 ] );
    like( ( $f->rule( 1, '/sbin/iptables -D NOCHAIN -s 1.2.3.4 -j DROP' ) )[0], qr/^nft: Bad rule/, 'chain missing: same answer' );
};

subtest 'live › -L lists through nft' => sub
{
    my ( $f, $calls ) = nft( {}, [ [ 'table ip csf {', '}' ], 0 ], [ [ 'chain LOCALINPUT {' ], 0 ] );
    is_deeply( [ $f->rule( 1, '/sbin/iptables -v -L -n --line-numbers' ) ], [ 'table ip csf {', '}' ], 'filter -L shows the whole table' );
    is_deeply( $calls->[0]{argv}, [ '/usr/sbin/nft', 'list', 'table', 'ip', 'csf' ], 'nft list table' );
    is_deeply( [ $f->rule( 1, '/sbin/iptables -v -t nat -L -n --line-numbers' ) ], [], 'nat/raw/mangle -L add nothing (already in the table listing)' );
    is( scalar @{ $calls }, 1, 'and do not call nft' );
    $f->rule( 1, '/sbin/iptables -L LOCALINPUT -n' );
    is_deeply( $calls->[1]{argv}, [ '/usr/sbin/nft', 'list', 'chain', 'ip', 'csf', 'LOCALINPUT' ], '-L CHAIN' );
};

subtest 'live › nft errors come back as "nft:" lines' => sub
{
    my ( $f ) = nft( {}, [ [ '/dev/stdin:1:1-50: Error: Could not process rule: No such file or directory', 'add rule ip csf NOPE counter drop', '^^^' ], 1 ] );
    my @r = $f->rule( 1, '/sbin/iptables -A NOPE -j DROP' );
    is( $r[0], 'nft: Error: Could not process rule: No such file or directory', 'prefixed, location stripped' );

    ( $f ) = nft( {}, [ [], 1 ] );
    @r = $f->rule( 1, '/sbin/iptables -A X -j DROP' );
    like( $r[0], qr/^nft: command failed with no output/, 'failure with no output still reports' );
};

# #
#   restore_batch (FASTSTART)
# #

subtest 'restore_batch › batch mode feeds the model' => sub
{
    my ( $f, $calls ) = nft();
    $f->begin;
    $f->rule( 1, '/sbin/iptables -N ALLOWIN' );
    my @r = $f->restore_batch( 4, 'filter', [ '-A ALLOWIN -s 1.2.3.4 -j ACCEPT', '-A ALLOWIN -s 5.6.7.8 -j ACCEPT' ] );
    is_deeply( \@r, [], 'ok' );
    @r = $f->restore_batch( 4, 'nat', [ q{ -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-ports 8080} ] );
    is_deeply( \@r, [], 'nat table lines get their table back (the queue strips "-t nat")' );
    is( scalar @{ $calls }, 0, 'nothing sent yet' );
    my $t = $f->render;
    like( $t, qr/chain ALLOWIN \{\n\t\tip saddr 1\.2\.3\.4 counter accept .*\n\t\tip saddr 5\.6\.7\.8/, 'both rules, in order' );
    like( $t, qr/chain NAT_PREROUTING/, 'nat rule landed in the nat chain' );

    @r = $f->restore_batch( 4, 'filter', [ '-A ALLOWIN -s 1.1.1.1 -j ACCEPT', '-A ALLOWIN -m set --match-set x src -j ACCEPT' ] );
    like( $r[0], qr/^nft: -m set/, 'translation error is reported' );
    is( $r[1], 'Error occurred at line: 2', 'in the "Error occurred at line: N" form callers parse' );
};

subtest 'restore_batch › live mode is one transaction' => sub
{
    my ( $f, $calls ) = nft();
    my @r = $f->restore_batch( 4, 'filter', [ '-I DENYIN -s 1.1.1.1 -j DROP', '-I DENYIN -s 2.2.2.2 -j DROP', '-A DENYIN -s 3.3.3.3 -j DROP' ] );
    is_deeply( \@r, [], 'ok' );
    is( scalar @{ $calls }, 1, 'a single nft call' );
    my @lines = split /\n/, $calls->[0]{stdin};
    is( scalar @lines, 3, 'three statements' );
    like( $lines[0], qr/^insert rule ip csf DENYIN ip saddr 1\.1\.1\.1/, 'statement 1' );
    like( $lines[2], qr/^add rule ip csf DENYIN ip saddr 3\.3\.3\.3/, 'statement 3' );

    ( $f, $calls ) = nft( {}, [ [ '/dev/stdin:2:1-60: Error: Could not process rule: No such file or directory', 'x', '^' ], 1 ] );
    @r = $f->restore_batch( 6, 'filter', [ '-A A -s 1::1 -j DROP', '-A B -s 2::2 -j DROP', '-A C -s 3::3 -j DROP' ] );
    like( $r[0], qr/^nft: Error: Could not process rule/, 'kernel error' );
    is( $r[1], 'Error occurred at line: 2', 'nft statement 2 maps back to input line 2' );

    ( $f, $calls ) = nft();
    is_deeply( [ $f->restore_batch( 4, 'filter', [] ) ], [], 'empty batch is a no-op' );
    is( scalar @{ $calls }, 0, 'and sends nothing' );
};

# #
#   Teardown, persistence, liveness
# #

subtest 'teardown / save / restore' => sub
{
    my ( $f, $calls ) = nft();
    is_deeply( [ $f->teardown ], [], 'teardown ok' );
    is( scalar @{ $calls }, 2, 'ip and ip6 are separate transactions (ip6 may not exist)' );
    is( $calls->[0]{stdin}, "add table ip csf\ndelete table ip csf\n", 'add+delete: succeeds whether or not the table exists' );
    is( $calls->[1]{stdin}, "add table ip6 csf\ndelete table ip6 csf\n", 'ip6' );

    ( $f ) = nft( {}, [ [], 0 ], [ [ 'Error: ip6 unsupported' ], 1 ] );
    is_deeply( [ $f->teardown ], [], 'an ip6 failure is not reported' );
    ( $f ) = nft( {}, [ [ '/dev/stdin:1:1: Error: boom' ], 1 ], [ [], 0 ] );
    like( ( $f->teardown )[0], qr/^nft: Error: boom/, 'an ip failure is' );

    ( $f, $calls ) = nft( {}, [ [ 'table ip csf {', "\tchain INPUT {", "\t}", '}' ], 0 ], [ [ 'Error: No such file or directory' ], 1 ] );
    is_deeply( [ $f->save( 4 ) ], [ 'table ip csf {', "\tchain INPUT {", "\t}", '}' ], 'save returns the listing' );
    is_deeply( $calls->[0]{argv}, [ '/usr/sbin/nft', 'list', 'table', 'ip', 'csf' ], 'nft list table ip csf' );
    is_deeply( [ $f->save( 6 ) ], [], 'save with no table returns nothing' );

    ( $f, $calls ) = nft();
    $f->restore( 4, [ 'table ip csf {', '}' ] );
    is( $calls->[0]{stdin}, "add table ip csf\ndelete table ip csf\ntable ip csf {\n}\n", 'restore replaces the table atomically' );
    $f->restore( 6, [ 'table ip6 csf {', '}' ] );
    like( $calls->[1]{stdin}, qr/^add table ip6 csf\ndelete table ip6 csf\ntable ip6 csf \{/, 'ip6 restore' );

    ok( $f->can_save( 4 ), 'can_save is true when nft exists' ) if -x '/usr/sbin/nft';
    my $none = ConfigServer::Firewall->new( { %CFG, NFT => '/nonexistent' } );
    ok( !$none->can_save( 4 ), 'can_save false without nft' );
};

subtest 'liveness / sets' => sub
{
    my ( $f ) = nft();
    is( $f->loaded_cmd, '/usr/sbin/nft list chain ip csf LOCALINPUT', 'loaded_cmd' );
    is( $f->loaded_state( 'table ip csf {', "\tchain LOCALINPUT {", "\t}", '}' ), 'loaded', 'chain present' );
    is( $f->loaded_state( 'Error: No such file or directory; did you mean table ...' ), 'missing', 'chain/table absent' );
    is( $f->loaded_state( ), 'missing', 'no output' );

    ok( !$f->set_available, 'no ipset' );
    is_deeply( [ $f->set_save ], [], 'set_save is a clean no-op' );
    eval { $f->set_create( 'x' ) };
    like( $@, qr/set_create\(\) is not implemented yet/, 'set operations fail loudly until Phase 3' );
};

subtest 'base class defaults make begin/commit safe for the iptables backend' => sub
{
    my $ipt = ConfigServer::Firewall->new( { %CFG, FIREWALL_BACKEND => 'iptables' } );
    is_deeply( [ $ipt->begin ], [], 'begin' );
    ok( !$ipt->in_batch, 'never in batch' );
    is_deeply( [ $ipt->commit ], [], 'commit' );
    is_deeply( [ $ipt->teardown ], [], 'teardown' );
};

# #
#   Parser pass: everything rendered above, through the real nft grammar checker
# #

subtest 'nft -c parses everything the backend rendered' => sub
{
    my $nft = '/usr/sbin/nft';
    plan skip_all => 'nft binary not installed' unless -x $nft;

    my $dir = tempdir( CLEANUP => 1 );

    # control 1: a known good file must be rejected only for the (expected, unprivileged) kernel reason
    open( my $g, '>', "$dir/good.nft" ) or die; print $g "table ip t {\n chain c {\n counter accept\n }\n}\n"; close $g;
    my $good = `$nft -c -f $dir/good.nft 2>&1`;
    plan skip_all => "nft -c behaves differently here, cannot use it as a parser: $good"
        unless $good =~ /^netlink: Error: cache initialization failed|^\s*$/;

    # control 2: a known bad file must be caught
    open( my $b, '>', "$dir/bad.nft" ) or die; print $b "table ip t {\n chain c {\n counter acceptt\n }\n}\n"; close $b;
    like( `$nft -c -f $dir/bad.nft 2>&1`, qr/syntax error/, 'control: the parser does detect a grammar error' );

    ok( scalar @ORACLE > 20, 'collected ' . scalar( @ORACLE ) . ' scripts' );

    my $i = 0;
    my @bad;
    foreach my $script ( @ORACLE )
    {
        $i++;
        open( my $o, '>', "$dir/s$i.nft" ) or die; print $o $script; close $o;
        my $out = `$nft -c -f $dir/s$i.nft 2>&1`;
        my @errs = grep { !/cache initialization failed|Operation not permitted/ and /Error|error/ } split /\n/, $out;
        push @bad, "script $i: $errs[0]\n$script" if @errs;
    }
    is( scalar @bad, 0, 'no grammar errors in any rendered script' ) or diag( join( "\n", @bad[ 0 .. ( $#bad < 2 ? $#bad : 2 ) ] ) );

    # and all the translator cases, wrapped in a chain, as one script
    my @rules = map { tr_text( $fw, $_->[1] ) } grep { $_->[1] !~ /-t (nat|raw)/ } @CASES;
    open( my $a, '>', "$dir/cases.nft" ) or die;
    print $a "table ip csf {\n chain X {\n", join( "\n", map { "  $_" } grep { !/^ERR/ } @rules ), "\n }\n}\n";
    close $a;
    my @cerr = grep { !/cache initialization failed|Operation not permitted/ and /Error|error/ } split /\n/, `$nft -c -f $dir/cases.nft 2>&1`;
    is( scalar @cerr, 0, 'all single-rule translations parse' ) or diag( $cerr[0] );
};

done_testing( );
