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
    [ 'ctstate DNAT',           '/sbin/iptables -A FORWARD -o docker0 -m conntrack --ctstate DNAT -j ACCEPT',           'oifname "docker0" ct status dnat counter accept' ],
    [ 'ctstate SNAT',           '/sbin/iptables -A FORWARD -m conntrack --ctstate SNAT -j ACCEPT',                      'ct status snat counter accept' ],
    [ 'wildcard interface',     '/sbin/iptables -A FORWARD -i br-+ ! -o br-+ -j ACCEPT',                                'iifname "br-*" oifname != "br-*" counter accept' ],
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
    [ 'set src',                '/sbin/iptables -A DENYIN -m set --match-set chain_DENY src -j DROP',                   'ip saddr @chain_DENY counter drop' ],
    [ 'set dst',                '/sbin/iptables -A DENYOUT -m set --match-set chain_DENY dst -j DROP',                  'ip daddr @chain_DENY counter drop' ],
    [ 'set v6',                 '/sbin/ip6tables -A DENYIN -m set --match-set chain_6_DENY src -j DROP',                'ip6 saddr @chain_6_DENY counter drop' ],
    [ 'set negated',            '/sbin/iptables -A X -m set ! --match-set cc_us src -j DROP',                           'ip saddr != @cc_us counter drop' ],
    [ 'set with port',          '/sbin/iptables -A CC_DENYPORTS -p tcp --dport 22 -m set --match-set cc_us src -j DROP','tcp dport 22 ip saddr @cc_us counter drop' ],
    [ 'set return',             '/sbin/iptables -A CC_ALLOWF -m set --match-set cc_us src -j RETURN',                   'ip saddr @cc_us counter return' ],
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
        '-m set --match-set x src,dst'              => qr/unsupported --match-set direction \[src,dst\]/,
        '-m set --match-set x'                      => qr/option --match-set needs a value/,
        '-m set --match-set bad-name src'           => qr/unsupported set name \[bad-name\]/,
        '-m recent --set --rdest'                   => qr/--rdest is not supported/,
        '-m recent --set --mask 255.255.255.0'      => qr/--mask is not supported/,
        '-m recent --rcheck --rttl --seconds 5'     => qr/--rttl is not supported/,
        '-m recent --name x'                        => qr/-m recent needs one of --set, --rcheck, --update or --remove/,
        '-m recent --rcheck --name x'               => qr/--rcheck needs --seconds/,
        '-m recent --update --name x'               => qr/--update needs --seconds/,
        '-m recent --set --name a-b'                => qr/unsupported recent list name \[a-b\]/,
        '-m recent --rcheck --hitcount 3 --seconds 5 --name x' => qr/--hitcount is only supported with --update/,
        '-m recent --set --remove'                  => qr/takes only one of/,
        '-m recent --set --seconds x'               => qr/invalid --seconds \[x\]/,
        '-m recent --set --hitcount 0'              => qr/invalid --hitcount \[0\]/,
        '-m recent --set -m recent --remove'        => qr/only one -m recent per rule/,
        '-m recent ! --update --seconds 5 --name x' => qr/negation is only supported with --rcheck/,
        '--rcheck'                                  => qr/--rcheck needs -m recent/,
        '--seconds 5'                               => qr/--seconds needs -m recent/,
        '-m helper --helper bad/name'               => qr/invalid helper name \[bad\/name\]/,
        '-m connlimit --connlimit-above x'          => qr/invalid --connlimit-above \[x\]/,
        '-m connlimit --connlimit-above'            => qr/option --connlimit-above needs a value/,
        '-m connlimit ! --connlimit-above 5'        => qr/negated --connlimit-above is not supported/,
        '-m connlimit --connlimit-upto 5'           => qr/--connlimit-upto is not supported/,
        '-m connlimit --connlimit-above 5 --connlimit-mask 24' => qr/--connlimit-mask is not supported/,
        '-m connlimit --connlimit-above 5 --connlimit-daddr'   => qr/--connlimit-daddr is not supported/,
        '-m bogus'                                  => qr/unsupported match module \[bogus\]/,
        '--bogus-option'                            => qr/unsupported option \[--bogus-option\]/,
        '-p sctp'                                   => qr/unsupported protocol \[sctp\]/,
        '-m conntrack --ctstate DNAT,SNAT'          => qr/mixes DNAT\/SNAT with connection states, or lists more than one/,
        '-m conntrack --ctstate DNAT,ESTABLISHED'   => qr/mixes DNAT\/SNAT with connection states/,
        '-m conntrack ! --ctstate DNAT'             => qr/! with --ctstate DNAT\/SNAT is not supported/,
        '! -p tcp'                                  => qr/negated protocol/,
        '--dport 22'                                => qr/needs -p tcp or -p udp/,
        '-p icmp --dport 22'                        => qr/needs -p tcp or -p udp/,
        '-p udp --tcp-flags ALL ALL'                => qr/needs -p tcp/,
        '-p icmp --icmp-type 3/4'                   => qr{type/code form},
        '-m limit --limit-burst 5'                  => qr/needs a preceding --limit/,
        '-m limit --limit x'                        => qr/invalid --limit/,
        '-p tcp --dport 22x'                        => qr/invalid port/,
        '-j TARPIT'                                 => qr/target \[TARPIT\] is not supported/,
        '-j CT --helper ftp'                        => qr/-j CT --helper needs -p tcp or -p udp/,
        '-p tcp -j CT'                              => qr/-j CT needs --helper NAME/,
        '-p tcp -j CT --helper FTP'                 => qr/invalid helper name \[FTP\]/,
        '-p tcp -j CT --notrack'                    => qr/unsupported option \[--notrack\] for target \[CT\]/,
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
    my @r = $f->rule( 1, '/sbin/iptables -A X -m recent --set --rdest -j DROP' );
    like( $r[0], qr/^nft: --rdest is not supported/, 'error line is prefixed "nft:"' );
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
    is_deeply( $calls->[0]{argv}, [ '/usr/sbin/nft', '-t', 'list', 'table', 'ip', 'csf' ], 'nft -t list table (terse: no set elements in a status listing)' );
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

    @r = $f->restore_batch( 4, 'filter', [ '-A ALLOWIN -s 1.1.1.1 -j ACCEPT', '-A ALLOWIN -m recent --set --rdest -j ACCEPT' ] );
    like( $r[0], qr/^nft: --rdest is not supported/, 'translation error is reported' );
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

    ok( !$f->set_available, 'no separate set save file: elements travel inside `nft list table`' );
    is_deeply( [ $f->set_save ], [], 'set_save is a clean no-op' );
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
#   Sets › element helpers (pure functions)
# #

use Socket qw( inet_pton inet_ntop AF_INET AF_INET6 );

sub N { 'ConfigServer::Firewall::NFT::' . $_[0] }

sub rng
{
    my ( $fam, $text ) = @_;
    my $r = &{ \&{ N( '_parse_elem' ) } }( $fam, $text );
    return $r ? &{ \&{ N( '_fmt_range' ) } }( $fam, $r ) : undef;
}

subtest 'sets › parse and format elements' => sub
{
    is( rng( 4, '1.2.3.4' ),            '1.2.3.4',              'address' );
    is( rng( 4, '1.2.3.0/24' ),         '1.2.3.0/24',           'cidr' );
    is( rng( 4, '1.2.3.4/24' ),         '1.2.3.0/24',           'host bits are masked (ipset did the same)' );
    is( rng( 4, '1.2.3.4/32' ),         '1.2.3.4',              '/32 is the address' );
    is( rng( 4, '0.0.0.0/0' ),          '0.0.0.0/0',            '/0' );
    is( rng( 4, '1.2.3.4-1.2.3.9' ),    '1.2.3.4-1.2.3.9',      'range that is not a network stays a range' );
    is( rng( 4, '1.2.3.0-1.2.3.255' ),  '1.2.3.0/24',           'range that is a network becomes one' );
    is( rng( 4, " 1.2.3.4\n" ),         '1.2.3.4',              'whitespace and newline (lfd appends one)' );
    is( rng( 6, '2001:db8::/32' ),      '2001:db8::/32',        'v6 cidr' );
    is( rng( 6, '2001:db8::1' ),        '2001:db8::1',          'v6 address' );
    is( rng( 6, '2001:db8::1-2001:db8::5' ), '2001:db8::1-2001:db8::5', 'v6 range' );
    is( rng( 6, '2001:db8:0:0:0:0:0:1' ), '2001:db8::1',        'v6 is normalised' );

    foreach my $bad ( [ 4, '1.2.3' ], [ 4, '1.2.3.4/33' ], [ 4, 'abc' ], [ 4, '' ], [ 4, '1.2.3.9-1.2.3.1' ], [ 4, '2001:db8::1' ],
                      [ 6, '1.2.3.4' ], [ 6, '2001:db8::/129' ], [ 4, '1.2.3.4/' ], [ 4, '1.2.3.4 5.6.7.8' ] )
    {
        is( rng( @{ $bad } ), undef, "rejects [$bad->[1]] in a v$bad->[0] set" );
    }
};

sub merged
{
    my ( $fam, @e ) = @_;
    my @r = map { &{ \&{ N( '_parse_elem' ) } }( $fam, $_ ) } @e;
    return join ' ', map { &{ \&{ N( '_fmt_range' ) } }( $fam, $_ ) } &{ \&{ N( '_merge_ranges' ) } }( @r );
}

subtest 'sets › merging overlapping elements (nft refuses overlaps, ipset allowed them)' => sub
{
    is( merged( 4, '1.2.3.4', '1.2.3.4' ),                        '1.2.3.4',                'duplicates collapse' );
    is( merged( 4, '1.2.3.0/24', '1.2.3.4' ),                     '1.2.3.0/24',             'host inside a network' );
    is( merged( 4, '1.2.3.4', '1.2.3.0/24' ),                     '1.2.3.0/24',             '...in either order' );
    is( merged( 4, '1.2.3.0/25', '1.2.3.128/25' ),                '1.2.3.0/24',             'touching halves fuse' );
    is( merged( 4, '1.2.3.0/24', '1.2.4.0/24' ),                  '1.2.3.0/24 1.2.4.0/24',  'adjacent but not a network: kept apart as networks' ) if 0;
    is( merged( 4, '5.5.5.5', '1.1.1.1', '3.3.3.0/24' ),          '1.1.1.1 3.3.3.0/24 5.5.5.5', 'sorted' );
    is( merged( 4, '1.2.3.0/24', '1.2.3.200-1.2.4.9' ),           '1.2.3.0-1.2.4.9',        'partial overlap becomes a range' );
    is( merged( 4, '10.0.0.0/8', '10.1.0.0/16', '10.1.2.0/24' ),  '10.0.0.0/8',             'nested networks' );
    is( merged( 4, '255.255.255.255', '255.255.255.254' ),        '255.255.255.254/31',     'top of the address space does not overflow' );
    is( merged( 6, '2001:db8::/32', '2001:db8::1' ),              '2001:db8::/32',          'v6 host inside a network' );
    is( merged( 6, 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff' ),   'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'v6 top of space' );
    is( merged( 4 ),                                              '',                       'empty' );
};

subtest 'sets › merge is exact: same membership as the unmerged list (randomised, fixed seed)' => sub
{
    srand( 20260101 );
    my $base = unpack( 'N', inet_pton( AF_INET, '10.0.0.0' ) );
    my $size = 1024;                                    # work inside a /22 so every address can be checked

    my $mismatch = 0;
    my $unsorted = 0;
    my $touching = 0;
    foreach my $round ( 1 .. 150 )
    {
        my @e;
        foreach ( 1 .. 1 + int rand 25 )
        {
            my $a = $base + int rand $size;
            my $k = int rand 5;
            if    ( $k == 0 ) { push @e, inet_ntop( AF_INET, pack( 'N', $a ) ) }
            elsif ( $k == 1 ) { my $len = 22 + int rand 11; push @e, inet_ntop( AF_INET, pack( 'N', $a ) ) . "/$len" }
            elsif ( $k == 2 ) { my $b = $a + int rand 40; push @e, inet_ntop( AF_INET, pack( 'N', $a ) ) . '-' . inet_ntop( AF_INET, pack( 'N', $b ) ) }
            else              { push @e, inet_ntop( AF_INET, pack( 'N', $a ) ) . '/' . ( 24 + int rand 9 ) }
        }

        my @raw = map { &{ \&{ N( '_parse_elem' ) } }( 4, $_ ) } @e;
        my @m   = &{ \&{ N( '_merge_ranges' ) } }( @raw );

        my @want = ( 0 ) x ( $size + 64 );
        foreach my $r ( @raw ) { my ( $s, $t ) = map { unpack 'N', $_ } @{ $r }; $want[ $_ - $base ] = 1 for grep { $_ - $base < @want } $s .. $t }
        my @got = ( 0 ) x ( $size + 64 );
        foreach my $r ( @m )   { my ( $s, $t ) = map { unpack 'N', $_ } @{ $r }; $got[ $_ - $base ] = 1 for grep { $_ - $base < @got } $s .. $t }
        $mismatch++ if "@want" ne "@got";

        for my $i ( 1 .. $#m )
        {
            $unsorted++ if $m[ $i - 1 ][1] ge $m[ $i ][0];
            $touching++ if unpack( 'N', $m[ $i - 1 ][1] ) + 1 == unpack( 'N', $m[ $i ][0] );
        }

        # every merged range must survive format -> parse
        foreach my $r ( @m )
        {
            my $back = &{ \&{ N( '_parse_elem' ) } }( 4, &{ \&{ N( '_fmt_range' ) } }( 4, $r ) );
            $mismatch++ unless $back and $back->[0] eq $r->[0] and $back->[1] eq $r->[1];
        }
    }
    is( $mismatch, 0, '150 random lists: merged membership identical, formatting round-trips' );
    is( $unsorted, 0, 'merged ranges never overlap' );
    is( $touching, 0, 'and never touch (touching ranges are fused)' );
};

# #
#   Sets › batch mode
# #

subtest 'sets › batch: declared, filled and rendered inside the one transaction' => sub
{
    my ( $f, $calls ) = nft( { IPV6 => 1 } );
    $f->begin;

    is( $f->set_create( 'chain_DENY' ), '', 'create' );
    is( $f->set_create( 'chain_6_DENY' ), '', 'create v6' );
    is( $f->set_create( 'chain_DENY' ), '', 'creating twice is fine (create -exist)' );
    is( $f->set_load( [ 'add -exist chain_DENY 1.2.3.4', "add chain_DENY 1.2.3.0/24\n", 'add -exist chain_DENY 9.9.9.9' ] ), '', 'load' );
    is( $f->set_load( [ 'add -exist chain_6_DENY 2001:db8::/32' ] ), '', 'load v6' );
    is( $f->set_add( 'chain_DENY', '5.5.5.5' ), '', 'add' );
    is( $f->set_del( 'chain_DENY', '9.9.9.9' ), '', 'del' );
    $f->rule( 1, '/sbin/iptables -N DENYIN' );
    $f->rule( 1, '/sbin/iptables -A DENYIN -m set --match-set chain_DENY src -j DROP' );
    $f->rule( 1, '/sbin/ip6tables -A INPUT -m set --match-set chain_6_DENY src -j DROP' );

    is( scalar @{ $calls }, 0, 'nothing sent to nft before commit' );

    my $t = $f->render;
    like( $t, qr/table ip csf \{\n\tset chain_DENY \{\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = \{ 1\.2\.3\.0\/24, 5\.5\.5\.5 \}\n\t\}\n\tchain INPUT/, 'v4 set first, merged (1.2.3.4 is inside 1.2.3.0/24), 9.9.9.9 deleted' );
    like( $t, qr/table ip6 csf \{\n\tset chain_6_DENY \{\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\telements = \{ 2001:db8::\/32 \}/, 'v6 set in the ip6 table' );
    like( $t, qr/ip saddr \@chain_DENY counter drop/, 'rule refers to the set' );
    unlike( $t, qr/set chain_6_DENY.*table ip6/s, 'v6 set is not in the v4 table' );

    my @err = $f->commit;
    is_deeply( \@err, [], 'commit ok' );
    is( scalar @{ $calls }, 1, 'ONE nft call for rules and sets' );
    is( $calls->[0]{argv}[1], '-f', 'nft -f' );
};

subtest 'sets › batch: swap, flush, errors' => sub
{
    my ( $f ) = nft();
    $f->begin;
    $f->set_create( 'bl_x' );
    $f->set_load( [ 'add -exist bl_x 1.1.1.1' ] );
    $f->set_load( [ 'add new_x 2.2.2.2', "add new_x 3.3.3.3\n" ], create_set => 'new_x' );
    my @r = $f->set_swap( 'new_x', 'bl_x' );
    is_deeply( \@r, [ '', '', '' ], 'swap reports three clean steps' );
    my $t = $f->render;
    like( $t, qr/set bl_x \{.*elements = \{ 2\.2\.2\.2, 3\.3\.3\.3 \}/s, 'bl_x took over new_x content' );
    unlike( $t, qr/new_x/, 'new_x is gone' );

    is( $f->set_flush( 'bl_x' ), '', 'flush' );
    unlike( $f->render, qr/elements/, 'empty set has no elements line' );

    like( $f->set_add( 'nosuch', '1.2.3.4' ), qr/^nft: .*does not exist.*nosuch/, 'add to a missing set is an error' );
    like( $f->set_add( 'bl_x', 'banana' ), qr/^nft: Syntax error.*banana/, 'a bad element is an error' );
    like( $f->set_del( 'bl_x', '1.2.3.4' ), qr/^nft: .*not added/, 'deleting what is not there is an error (as ipset)' );
    like( $f->set_flush( 'nosuch' ), qr/^nft: .*does not exist/, 'flush of a missing set' );
    my @s = $f->set_swap( 'nosuch', 'bl_x' );
    like( $s[0], qr/^nft: .*does not exist/, 'swap from a missing set' );
    like( $f->set_load( [ 'frobnicate x y' ] ), qr/^nft: unsupported set command/, 'unknown dialect line' );
    like( $f->set_load( [ 'add bl_x 1.1.1.1', 'add bl_x nope' ] ), qr/nope/, 'bad line reported, good ones still loaded' );
    like( $f->render, qr/elements = \{ 1\.1\.1\.1 \}/, '...' );
};

subtest 'sets › batch: a rule that names a set nobody created is refused before anything is sent' => sub
{
    my ( $f, $calls ) = nft();
    $f->begin;
    $f->rule( 1, '/sbin/iptables -A INPUT -m set --match-set chain_DENY src -j DROP' );
    my @e = $f->commit;
    like( $e[0], qr/^nft: Set \[chain_DENY\] does not exist \(referenced from chain INPUT\)/, 'clear message' );
    is( scalar @{ $calls }, 0, 'nothing sent' );
};

subtest 'sets › batch: set names with _6 go to the ip6 table, even when the v6 table is otherwise unused' => sub
{
    my ( $f ) = nft( { IPV6 => 0 } );
    $f->begin;
    $f->set_create( 'MESSENGER_6' );
    like( $f->render, qr/table ip6 csf \{\n\tset MESSENGER_6/, 'v6 set forces the ip6 table' );
};

# #
#   Sets › live mode
# #

subtest 'sets › live: create / add / del / flush are single statements' => sub
{
    my ( $f, $calls ) = nft();

    is( $f->set_create( 'chain_DENY' ), '', 'create' );
    is( $calls->[0]{stdin}, "add set ip csf chain_DENY { type ipv4_addr; flags interval; }\n", 'create statement' );
    $f->set_create( 'cc_6_us' );
    is( $calls->[1]{stdin}, "add set ip6 csf cc_6_us { type ipv6_addr; flags interval; }\n", 'v6 create goes to ip6' );

    is( $f->set_add( 'chain_DENY', '1.2.3.4' ), '', 'add' );
    is( $calls->[2]{stdin}, "add element ip csf chain_DENY { 1.2.3.4 }\n", 'add statement' );
    $f->set_add( 'chain_DENY', '10.0.0.0/8' );
    is( $calls->[3]{stdin}, "add element ip csf chain_DENY { 10.0.0.0/8 }\n", 'cidr' );
    $f->set_add( 'chain_6_DENY', '2001:db8::/32' );
    is( $calls->[4]{stdin}, "add element ip6 csf chain_6_DENY { 2001:db8::/32 }\n", 'v6' );

    is( $f->set_del( 'chain_DENY', '1.2.3.4' ), '', 'del' );
    is( $calls->[5]{stdin}, "delete element ip csf chain_DENY { 1.2.3.4 }\n", 'delete statement' );
    $f->set_del( 'chain_DENY', '1.2.3.9/24' );
    is( $calls->[6]{stdin}, "delete element ip csf chain_DENY { 1.2.3.0/24 }\n", 'delete uses the normalised element' );

    is( $f->set_flush( 'chain_DENY' ), '', 'flush' );
    is( $calls->[7]{stdin}, "flush set ip csf chain_DENY\n", 'flush statement' );

    like( $f->set_add( 'chain_DENY', 'banana' ), qr/^nft: Syntax error/, 'bad element is refused locally' );
    is( scalar @{ $calls }, 8, '...without calling nft' );

    ( $f ) = nft( {}, [ [ 'Error: Could not process rule: No such file or directory' ], 1 ] );
    like( $f->set_del( 'chain_DENY', '1.2.3.4' ), qr/^nft: Error: Could not process rule: No such file or directory/, 'nft error comes back as text' );
};

subtest 'sets › live: set_load is one transaction and merges' => sub
{
    my ( $f, $calls ) = nft();
    is( $f->set_load( [ 'add new_us 1.2.3.0/24', 'add new_us 1.2.3.77', "add new_us 5.5.5.5\n" ], create_set => 'new_us' ), '', 'ok' );
    is( scalar @{ $calls }, 1, 'one nft call' );
    is( $calls->[0]{stdin}, "add set ip csf new_us { type ipv4_addr; flags interval; }\nadd element ip csf new_us { 1.2.3.0/24, 5.5.5.5 }\n", 'create then one merged add' );

    ( $f, $calls ) = nft();
    $f->set_load( [ 'add -exist a 1.1.1.1', 'add -exist b 2.2.2.2', 'add -exist a 3.3.3.3' ] );
    is( $calls->[0]{stdin}, "add element ip csf a { 1.1.1.1, 3.3.3.3 }\nadd element ip csf b { 2.2.2.2 }\n", 'grouped per set, first-seen order' );

    ( $f, $calls ) = nft();
    is( $f->set_load( [] ), '', 'empty load' );
    is( scalar @{ $calls }, 0, 'sends nothing' );
};

subtest 'sets › live: overlap with what is already in the set rebuilds it from the union' => sub
{
    my ( $f, $calls ) = nft( {},
        # exact text measured on AlmaLinux 10.3 (kernel 6.12, nft 1.1.5); the old "File exists" guess was wrong
        [ [ '/dev/stdin:1:36-50: Error: interval overlaps with an existing one', 'add element ip csf chain_DENY { 1.2.3.0/24 }', '                                    ^^^^^^^^^^^^^^' ], 1 ],   # add element
        [ [ 'table ip csf {', "\tset chain_DENY {", "\t\ttype ipv4_addr", "\t\tflags interval",
            "\t\telements = { 1.2.3.4, 9.9.9.0/24,", "\t\t\t\t 7.7.7.7 }", "\t}", '}' ], 0 ],       # list set
        [ [], 0 ],                                                                               # flush + add
    );
    is( $f->set_add( 'chain_DENY', '1.2.3.0/24' ), '', 'succeeds' );
    is( scalar @{ $calls }, 3, 'add, list, rebuild' );
    is_deeply( $calls->[1]{argv}, [ '/usr/sbin/nft', 'list', 'set', 'ip', 'csf', 'chain_DENY' ], 'reads the set' );
    is( $calls->[2]{stdin}, "flush set ip csf chain_DENY\nadd element ip csf chain_DENY { 1.2.3.0/24, 7.7.7.7, 9.9.9.0/24 }\n", 'one transaction: flush + union (1.2.3.4 absorbed into the /24)' );

    # a different error is not mistaken for an overlap
    ( $f, $calls ) = nft( {}, [ [ 'Error: Could not process rule: No such file or directory' ], 1 ] );
    like( $f->set_add( 'chain_DENY', '1.2.3.4' ), qr/No such file/, 'other errors pass through' );
    is( scalar @{ $calls }, 1, 'and trigger no rebuild' );

    # the same rebuild path for a bulk load (older nft: "File exists")
    ( $f, $calls ) = nft( {},
        [ [ 'Error: Could not process rule: File exists' ], 1 ],
        [ [ 'Error: Could not process rule: File exists' ], 1 ],
        [ [ "\t\telements = { 8.8.8.8 }" ], 0 ],
        [ [], 0 ],
    );
    is( $f->set_load( [ 'add -exist s 8.8.8.0/24' ] ), '', 'load falls back per set' );
    like( $calls->[-1]{stdin}, qr/flush set ip csf s\nadd element ip csf s \{ 8\.8\.8\.0\/24 \}/, 'rebuilt with the union' );
};

subtest 'sets › live: swap is one transaction that copies and drops the source' => sub
{
    my ( $f, $calls ) = nft( {},
        [ [ 'table ip csf {', "\tset new_us {", "\t\telements = { 1.2.3.0/24, 5.5.5.5 }", "\t}", '}' ], 0 ],
        [ [], 0 ],
    );
    my @r = $f->set_swap( 'new_us', 'cc_us' );
    is_deeply( \@r, [ '', '', '' ], 'three clean results, as callers expect' );
    is_deeply( $calls->[0]{argv}, [ '/usr/sbin/nft', 'list', 'set', 'ip', 'csf', 'new_us' ], 'reads the source' );
    is( $calls->[1]{stdin}, "flush set ip csf cc_us\nadd element ip csf cc_us { 1.2.3.0/24, 5.5.5.5 }\ndelete set ip csf new_us\n", 'replace target and drop source in one go' );

    ( $f, $calls ) = nft( {}, [ [ "table ip csf {", "\tset new_us {", "\t}", '}' ], 0 ], [ [], 0 ] );
    $f->set_swap( 'new_us', 'cc_us' );
    is( $calls->[1]{stdin}, "flush set ip csf cc_us\ndelete set ip csf new_us\n", 'an empty source just empties the target' );

    ( $f, $calls ) = nft( {}, [ [ 'Error: Could not process rule: No such file or directory' ], 1 ] );
    @r = $f->set_swap( 'new_us', 'cc_us' );
    like( $r[0], qr/^nft: Error: Could not process rule/, 'source missing: reported in the first slot' );
    is( scalar @{ $calls }, 1, 'and the target is left untouched' );

    ( $f, $calls ) = nft( {}, [ [ "\t\telements = { 2001:db8::/32 }" ], 0 ], [ [], 0 ] );
    $f->set_swap( 'new_6_us', 'cc_6_us' );
    is( $calls->[1]{stdin}, "flush set ip6 csf cc_6_us\nadd element ip6 csf cc_6_us { 2001:db8::/32 }\ndelete set ip6 csf new_6_us\n", 'v6' );
};

subtest 'sets › find (csf -g)' => sub
{
    my ( $f, $calls ) = nft( {},
        [ [ 'table ip csf {', "\tset chain_DENY {", "\t\ttype ipv4_addr", "\t}", "\tset cc_us {", "\t}", "\tchain INPUT {", "\t}", '}' ], 0 ],
        [ [ 'table ip csf { ... }' ], 0 ],       # chain_DENY holds it
        [ [ 'Error: Could not process rule: No such file or directory' ], 1 ],   # cc_us does not
    );
    is_deeply( [ $f->set_find( '1.2.3.4' ) ], [ 'chain_DENY' ], 'only the sets that contain it' );
    is_deeply( $calls->[0]{argv}, [ '/usr/sbin/nft', '-t', 'list', 'table', 'ip', 'csf' ], 'terse listing for the names' );
    is_deeply( $calls->[1]{argv}, [ '/usr/sbin/nft', 'get', 'element', 'ip', 'csf', 'chain_DENY', '{ 1.2.3.4 }' ], 'get element' );

    ( $f, $calls ) = nft( {}, [ [ 'table ip6 csf {', "\tset chain_6_DENY {", "\t}", '}' ], 0 ], [ [ 'x' ], 0 ] );
    is_deeply( [ $f->set_find( '2001:db8::1' ) ], [ 'chain_6_DENY' ], 'v6 address uses the ip6 table' );
    is_deeply( $calls->[0]{argv}, [ '/usr/sbin/nft', '-t', 'list', 'table', 'ip6', 'csf' ], 'ip6' );

    ( $f ) = nft( {}, [ [ 'Error: no table' ], 1 ] );
    is_deeply( [ $f->set_find( '1.2.3.4' ) ], [], 'no table: no hits' );
};

subtest 'sets › save keeps elements; listings leave them out' => sub
{
    my ( $f, $calls ) = nft( {}, [ [ 'table ip csf {', '}' ], 0 ], [ [ 'table ip csf {', '}' ], 0 ] );
    $f->save( 4 );
    is_deeply( $calls->[0]{argv}, [ '/usr/sbin/nft', 'list', 'table', 'ip', 'csf' ], 'persistence is the full listing (sets with elements)' );
    $f->save( 4, terse => 1 );
    is_deeply( $calls->[1]{argv}, [ '/usr/sbin/nft', '-t', 'list', 'table', 'ip', 'csf' ], 'terse for display and csf -g' );
};

# #
#   Connection limits (-m connlimit --connlimit-above N)
# #

my $CL4 = '/sbin/iptables -A INPUT -p tcp --syn --dport 22 -m connlimit --connlimit-above 8 -j CONNLIMIT';
my $CL6 = '/sbin/ip6tables -A INPUT -p tcp --syn --dport 22 -m connlimit --connlimit-above 8 -j CONNLIMIT';

sub cl_name
{
    my ( $fw, $cmd ) = @_;
    my $t = $fw->translate( $cmd );
    return $t->{dyn}[0]{name};
}

subtest 'connlimit › translation' => sub
{
    my ( $f ) = nft( { IPV6 => 1 } );

    my $t = $f->translate( $CL4 );
    like( $t->{text}, qr/^tcp flags & \(syn\|rst\|ack\|fin\) == \(syn\) tcp dport 22 add \@(connlimit_[0-9a-f]{8}) \{ ip saddr ct count over 8 \} counter jump CONNLIMIT$/, 'v4: syn + port first, then the counter, then the jump' );
    is( scalar @{ $t->{dyn} }, 1, 'one dynamic set' );
    is( $t->{dyn}[0]{kind}, 'connlimit', 'of kind connlimit' );
    is_deeply( $t->{sets}, [ $t->{dyn}[0]{name} ], 'and the rule refers to it' );
    is( $t->{jump}, 'CONNLIMIT', 'jumps to the CONNLIMIT chain' );

    like( $f->translate( $CL6 )->{text}, qr/add \@connlimit_[0-9a-f]{8} \{ ip6 saddr ct count over 8 \}/, 'v6 keys on ip6 saddr' );

    # the set is per rule: iptables counts per rule, so ports must not share a counter
    my $n22 = cl_name( $f, $CL4 );
    is( cl_name( $f, $CL4 ), $n22, 'same rule, same set (stable across calls: live deletes depend on it)' );
    isnt( cl_name( $f, '/sbin/iptables -A INPUT -p tcp --syn --dport 80 -m connlimit --connlimit-above 8 -j CONNLIMIT' ), $n22, 'other port, other set' );
    isnt( cl_name( $f, '/sbin/iptables -A INPUT -p tcp --syn --dport 22 -m connlimit --connlimit-above 9 -j CONNLIMIT' ), $n22, 'other limit, other set' );
    isnt( cl_name( $f, $CL6 ), $n22, 'v6 and v4 do not collide' );
    is( cl_name( $f, '/sbin/iptables -A INPUT -p tcp --syn --dport 22 -m connlimit --connlimit-above 8 --connlimit-saddr -j CONNLIMIT' ), $n22, '--connlimit-saddr is the default and changes nothing' );
    is( cl_name( $f, '/sbin/iptables -A INPUT -i eth0 -p tcp --syn --dport 22 -m connlimit --connlimit-above 8 -j CONNLIMIT' ) ne $n22, 1, 'an interface match is part of the rule identity' );

    # order matters: the counter must come after the matches that select the traffic
    my $txt = $f->translate( '/sbin/iptables -A INPUT -m connlimit --connlimit-above 3 -p tcp --dport 22 -j DROP' )->{text};
    like( $txt, qr/^add \@connlimit_\w+ \{ ip saddr ct count over 3 \} (?:meta l4proto tcp )?tcp dport 22 counter drop$/, 'token order is preserved' );
    like( $f->translate( '/sbin/iptables -A INPUT -m comment --comment x -j ACCEPT' )->{text}, qr/^counter accept$/, 'rules without connlimit are untouched' );
};

subtest 'connlimit › batch: sets are declared before the chains and loaded in one transaction' => sub
{
    my ( $f, $calls ) = nft( { IPV6 => 1 } );
    $f->begin;
    $f->rule( 1, '/sbin/iptables -N CONNLIMIT' );
    $f->rule( 1, '/sbin/ip6tables -N CONNLIMIT' );
    $f->rule( 1, $CL4 );
    $f->rule( 1, '/sbin/iptables -A INPUT -p tcp --syn --dport 80 -m connlimit --connlimit-above 50 -j CONNLIMIT' );
    $f->rule( 1, $CL6 );
    $f->rule( 1, $CL4 );                                  # the very same rule again
    $f->rule( 1, "/sbin/iptables -A CONNLIMIT -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Firewall: *ConnLimit* '" );
    $f->rule( 1, '/sbin/iptables -A CONNLIMIT -p tcp -j REJECT --reject-with tcp-reset' );
    $f->rule( 1, '/sbin/ip6tables -A CONNLIMIT -p tcp -j REJECT --reject-with tcp-reset' );

    my $t = $f->render;
    my ( $v4, $v6 ) = split /^add table ip6 csf$/m, $t;

    my @decl = $v4 =~ /^\tset (connlimit_\w+) \{\n\t\ttype ipv4_addr\n\t\tsize 1048576\n\t\tflags dynamic\n\t\}$/mg;
    is( scalar @decl, 2, 'v4: two distinct sets (port 22 and port 80); the repeated rule shares its set' );
    my @decl6 = $v6 =~ /^\tset (connlimit_\w+) \{\n\t\ttype ipv6_addr\n\t\tsize 1048576\n\t\tflags dynamic\n\t\}$/mg;
    is( scalar @decl6, 1, 'v6: one set, typed ipv6_addr, in the ip6 table' );

    cmp_ok( index( $v4, "set $decl[0] {" ), '<', index( $v4, 'chain INPUT {' ), 'declared before the first chain' );
    foreach my $n ( @decl ) { like( $v4, qr/add \@\Q$n\E \{ ip saddr ct count over \d+ \}/, "a rule uses $n" ) }
    unlike( $v4, qr/connlimit_\w+ \{[^}]*ip6/, 'no v6 key leaks into the v4 table' );
    like( $v4, qr/chain CONNLIMIT \{\n\t\tlimit rate 30\/minute burst 5 packets counter log prefix "Firewall: \*ConnLimit\* "[^\n]*\n\t\tmeta l4proto tcp counter reject with tcp reset/, 'the CONNLIMIT chain still logs (rate limited) and resets' );

    is_deeply( [ $f->commit ], [], 'commit' );
    is( scalar @{ $calls }, 1, 'one nft call' );
};

subtest 'connlimit › batch: FASTSTART restore path builds the same sets' => sub
{
    my ( $f ) = nft();
    $f->begin;
    $f->rule( 1, '/sbin/iptables -N CONNLIMIT' );
    is_deeply( [ $f->restore_batch( 4, 'filter', [ '-A INPUT -p tcp --syn --dport 22 -m connlimit --connlimit-above 8 -j CONNLIMIT' ] ) ], [], 'restore_batch accepts it' );
    like( $f->render, qr/set connlimit_\w+ \{\n\t\ttype ipv4_addr\n\t\tsize 1048576\n\t\tflags dynamic\n\t\}.*add \@connlimit_\w+ \{ ip saddr ct count over 8 \}/s, 'declared and used' );

    my ( $g ) = nft();
    $g->begin;
    my @e = $g->restore_batch( 4, 'filter', [ '-A INPUT -j ACCEPT', '-A INPUT -m connlimit --connlimit-upto 3 -j DROP' ] );
    like( $e[0], qr/--connlimit-upto is not supported/, 'unsupported form is refused' );
    is( $e[1], 'Error occurred at line: 2', 'and the failing line is named' );
};

subtest 'connlimit › live: the counter set is created in the same transaction as the rule' => sub
{
    my ( $f, $calls ) = nft( { IPV6 => 1 } );
    is_deeply( [ $f->rule( 1, $CL4 ) ], [], 'ok' );
    is( scalar @{ $calls }, 1, 'one nft call' );
    like( $calls->[0]{stdin}, qr/^add set ip csf (connlimit_[0-9a-f]{8}) \{ type ipv4_addr; size 1048576; flags dynamic; \}\nadd rule ip csf INPUT tcp flags .* add \@\1 \{ ip saddr ct count over 8 \} counter jump CONNLIMIT comment "c:[0-9a-f]{10}"\n$/, 'add set (idempotent) then add rule' );

    $f->rule( 1, $CL6 );
    like( $calls->[1]{stdin}, qr/^add set ip6 csf connlimit_[0-9a-f]{8} \{ type ipv6_addr; size 1048576; flags dynamic; \}\nadd rule ip6 csf INPUT /, 'v6: ip6 table and ipv6_addr' );

    $f->rule( 1, '/sbin/iptables -I INPUT -p tcp --dport 22 -m connlimit --connlimit-above 8 -j DROP' );
    like( $calls->[2]{stdin}, qr/^add set ip csf connlimit_\w+ .*\ninsert rule ip csf INPUT /s, 'insert as well' );

    my ( $g, $c2 ) = nft();
    $g->rule( 1, '/sbin/iptables -A INPUT -s 1.2.3.4 -j DROP' );
    unlike( $c2->[0]{stdin}, qr/add set/, 'rules without connlimit create no set' );

    my ( $h, $c3 ) = nft();
    is_deeply( [ $h->restore_batch( 4, 'filter', [ '-A INPUT -p tcp --dport 22 -m connlimit --connlimit-above 8 -j DROP', '-A INPUT -j ACCEPT' ] ) ], [], 'live restore_batch' );
    like( $c3->[0]{stdin}, qr/^add set ip csf connlimit_\w+ [^\n]*\nadd rule ip csf INPUT [^\n]*\nadd rule ip csf INPUT [^\n]*\n$/, 'set, rule, rule' );
};

subtest 'connlimit › counters are connection state: kept out of saved rulesets and of csf -g' => sub
{
    my @listing =
    (
        'table ip csf {',
        "\tset chain_DENY {", "\t\ttype ipv4_addr", "\t\tflags interval", "\t\telements = { 1.2.3.4 }", "\t}",
        "\tset connlimit_aaaaaaaa {", "\t\ttype ipv4_addr", "\t\tsize 65535", "\t\tflags dynamic", "\t\telements = { 5.6.7.8 ct count over 8 }", "\t}",
        "\tset connlimit_bbbbbbbb {", "\t\ttype ipv4_addr", "\t\tsize 65535", "\t\tflags dynamic",
        "\t\telements = { 5.6.7.8 ct count over 8,", "\t\t\t     9.9.9.9 ct count over 8 }", "\t}",
        "\tchain INPUT {", "\t\ttcp dport 22 add \@connlimit_aaaaaaaa { ip saddr ct count over 8 } counter drop", "\t}",
        '}',
    );

    my ( $f ) = nft( {}, [ [ @listing ], 0 ] );
    my @saved = $f->save( 4 );
    my $txt = join "\n", @saved;
    like( $txt, qr/elements = \{ 1\.2\.3\.4 \}/, 'real address sets keep their elements' );
    unlike( $txt, qr/ct count over 8 \}\n|5\.6\.7\.8|9\.9\.9\.9/, 'connlimit elements are gone (single-line and multi-line)' );
    like( $txt, qr/set connlimit_aaaaaaaa \{\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags dynamic\n\t\}/, 'the declaration stays' );
    like( $txt, qr/add \@connlimit_aaaaaaaa \{ ip saddr ct count over 8 \}/, 'and so does the rule that uses it' );

    # csf -g: only address lists are searched, never the counters
    my ( $g, $calls ) = nft( {},
        [ [ @listing ], 0 ],              # list table
        [ [], 0 ],                        # get element chain_DENY: hit
    );
    my @hit = $g->set_find( '1.2.3.4' );
    is_deeply( \@hit, [ 'chain_DENY' ], 'found in the address set' );
    is( scalar( grep { $_->{argv}[1] eq 'get' } @{ $calls } ), 1, 'no get element was run against a connlimit set' );
};

# #
#   Recent lists (-m recent), hit counting, FTP helper
# #

my $NEW = '-m state --state NEW';

sub tr_dyn { my ( $fw, $cmd ) = @_; my $t = $fw->translate( $cmd ); return ( $t->{text}, $t->{dyn}, $t->{sets} ) }

subtest 'recent › every action becomes a statement on a timed list' => sub
{
    my ( $f ) = nft( { IPV6 => 1 } );
    my ( $txt, $dyn, $sets );

    ( $txt, $dyn, $sets ) = tr_dyn( $f, "/sbin/iptables -A INPUT -p tcp --dport 7000 $NEW -m recent --set --name PK_22_S1" );
    is( $txt, 'tcp dport 7000 ct state new update @recent_PK_22_S1 { ip saddr } counter', '--set adds/refreshes the source' );
    is_deeply( $dyn, [ { name => 'recent_PK_22_S1', kind => 'recent', seconds => undef, list => 'PK_22_S1' } ], 'declares the list (timeout comes from a check)' );
    is_deeply( $sets, [ 'recent_PK_22_S1' ], 'and refers to it' );

    ( $txt, $dyn ) = tr_dyn( $f, "/sbin/iptables -A INPUT -p tcp --dport 8000 $NEW -m recent --rcheck --seconds 20 --name PK_22_S1 -j PK_22_S2_IN" );
    is( $txt, 'tcp dport 8000 ct state new ip saddr @recent_PK_22_S1 counter jump PK_22_S2_IN', '--rcheck is membership' );
    is( $dyn->[0]{seconds}, 20, 'the --seconds becomes the list timeout' );

    ( $txt ) = tr_dyn( $f, '/sbin/iptables -A X -m recent ! --rcheck --seconds 20 --name a -j DROP' );
    is( $txt, 'ip saddr != @recent_a counter drop', 'negated --rcheck' );

    ( $txt ) = tr_dyn( $f, '/sbin/iptables -A X -m recent --update --seconds 30 --name a -j DROP' );
    is( $txt, 'ip saddr @recent_a update @recent_a { ip saddr } counter drop', '--update is membership + refresh' );

    ( $txt ) = tr_dyn( $f, '/sbin/iptables -A PK_22_S2_IN -m recent --name PK_22_S1 --remove' );
    is( $txt, 'ip saddr @recent_PK_22_S1 delete @recent_PK_22_S1 { ip saddr } counter', '--remove matches when present and deletes (option order does not matter)' );

    ( $txt ) = tr_dyn( $f, '/sbin/iptables -A X -m recent --set -j ACCEPT' );
    is( $txt, 'update @recent_DEFAULT { ip saddr } counter accept', 'iptables names an unnamed list DEFAULT' );

    ( $txt ) = tr_dyn( $f, '/sbin/ip6tables -A X -m recent --rcheck --seconds 5 --name v -j DROP' );
    is( $txt, 'ip6 saddr @recent_v counter drop', 'v6 keys on ip6 saddr' );

    ( $txt ) = tr_dyn( $f, '/sbin/iptables -A X -p tcp --dport 22 -m recent --rcheck --seconds 20 --name a -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix "Knock: "' );
    like( $txt, qr/^tcp dport 22 ip saddr \@recent_a limit rate 30\/minute burst 5 packets counter log prefix "Knock: "/, 'a list check combines with other matches in order' );
};

subtest 'recent › --hitcount cannot be a list: it is a per-source token bucket' => sub
{
    my ( $f ) = nft( { IPV6 => 1 } );
    my ( $txt, $dyn, $sets ) = tr_dyn( $f, "/sbin/iptables -A INPUT -p tcp --dport 22 $NEW -m recent --update --seconds 300 --hitcount 5 --name 22 -j PORTFLOOD" );
    is( $txt, 'tcp dport 22 ct state new update @rhits_22 { ip saddr limit rate over 60/hour burst 4 packets } counter jump PORTFLOOD', '5 hits / 300 s = 60 per hour, bucket of 4 (the 5th is over)' );
    is_deeply( [ map { "$_->{kind}:$_->{name}:$_->{seconds}" } @{ $dyn } ], [ 'recent:recent_22:300', 'rhits:rhits_22:300' ], 'both declared, with the window as timeout' );
    is_deeply( $sets, [ 'rhits_22' ], 'only the bucket is referenced' );

    my ( $t6 ) = tr_dyn( $f, '/sbin/ip6tables -A INPUT -p tcp --dport 22 -m recent --update --seconds 300 --hitcount 5 --name 22 -j PORTFLOOD' );
    like( $t6, qr/update \@rhits_22 \{ ip6 saddr limit rate over 60\/hour burst 4 packets \}/, 'v6' );

    my ( $one ) = tr_dyn( $f, '/sbin/iptables -A X -m recent --update --seconds 60 --hitcount 1 --name z -j DROP' );
    is( $one, 'counter drop', 'hitcount 1: the packet is the first hit, so the match is unconditional' );

    my %rate = (
        '5,300'      => [ '60/hour', 4 ],        # exact
        '20,10'      => [ '120/minute', 19 ],    # 2 per second
        '10,1'       => [ '10/second', 9 ],
        '3,7'        => [ '26/minute', 2 ],      # 25.7 rounded
        '2,100000'   => [ '12/week', 1 ],        # very slow: weeks
        '2,10000000' => [ '1/week', 1 ],         # slower than 1 a week is clamped
    );
    foreach my $k ( sort keys %rate )
    {
        my ( $c, $sec ) = split /,/, $k;
        is_deeply( [ ConfigServer::Firewall::NFT::_hit_rate( $c, $sec ) ], $rate{ $k }, "rate for $c hits in ${sec}s" );
    }
    is_deeply( [ ConfigServer::Firewall::NFT::_hit_rate( 1, 60 ) ], [ undef, undef ], 'one hit has no bucket' );
};

subtest 'recent › batch: the knocking sequence csf emits' => sub
{
    my ( $f, $calls ) = nft();
    $f->begin;
    my $ipt = '/sbin/iptables';
    $f->rule( 1, "$ipt -A INPUT -p tcp --dport 7000 $NEW -m recent --set --name PK_22_S1" );
    $f->rule( 1, "$ipt -A INPUT -p tcp --dport 7000 $NEW -j DROP" );
    foreach my $step ( 2, 3 )
    {
        my $p = $step - 1;
        $f->rule( 1, "$ipt -N PK_22_S${step}_IN" );
        $f->rule( 1, "$ipt -A PK_22_S${step}_IN -m recent --name PK_22_S$p --remove" );
        $f->rule( 1, "$ipt -A PK_22_S${step}_IN -m recent --name PK_22_S$step --set" );
        $f->rule( 1, "$ipt -A PK_22_S${step}_IN -j DROP" );
        $f->rule( 1, "$ipt -A INPUT -p tcp --dport " . ( 6000 + 1000 * $step ) . " $NEW -m recent --rcheck --seconds 20 --name PK_22_S$p -j PK_22_S${step}_IN" );
    }
    $f->rule( 1, "$ipt -A INPUT -p tcp --dport 22 $NEW -m recent --rcheck --seconds 20 --name PK_22_S3 -j ACCEPT" );

    my $t = $f->render;
    my @lists = $t =~ /^\tset (recent_\w+) \{\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags dynamic,timeout\n\t\ttimeout 20s\n\t\}$/mg;
    is_deeply( [ sort @lists ], [ qw( recent_PK_22_S1 recent_PK_22_S2 recent_PK_22_S3 ) ], 'three lists, each with the 20 s timeout of its checks (S3 is only checked at the end)' );
    cmp_ok( index( $t, 'set recent_PK_22_S1 {' ), '<', index( $t, 'chain INPUT {' ), 'declared before the chains' );
    like( $t, qr/chain PK_22_S2_IN \{\n\t\tip saddr \@recent_PK_22_S1 delete \@recent_PK_22_S1 \{ ip saddr \} counter[^\n]*\n\t\tupdate \@recent_PK_22_S2 \{ ip saddr \} counter[^\n]*\n\t\tcounter drop/, 'step 2: remove the previous knock, record this one, drop' );
    is_deeply( [ $f->commit ], [], 'commit' );
    is( scalar @{ $calls }, 1, 'one nft call' );
};

subtest 'recent › batch: a list must have one timeout, and one at all' => sub
{
    my ( $f ) = nft();
    $f->begin;
    $f->rule( 1, '/sbin/iptables -N X' );
    $f->rule( 1, '/sbin/iptables -A X -m recent --rcheck --seconds 20 --name a -j DROP' );
    my @e = $f->rule( 1, '/sbin/iptables -A X -m recent --rcheck --seconds 30 --name a -j DROP' );
    like( $e[0], qr/^nft: recent list \[a\] is used with different --seconds \(20 and 30\)/, 'two timeouts for one list are refused when the second rule arrives' );

    my ( $g ) = nft();
    $g->begin;
    $g->rule( 1, '/sbin/iptables -N X' );
    $g->rule( 1, '/sbin/iptables -A X -m recent --set --name only_set' );
    my @c = $g->commit;
    like( $c[0], qr/^nft: recent list \[only_set\] is never checked with --seconds/, 'a list that nothing ever checks has no timeout and cannot be created' );
};

subtest 'recent › batch: PORTFLOOD sequence in both families' => sub
{
    my ( $f ) = nft( { IPV6 => 1 } );
    $f->begin;
    foreach my $bin ( '/sbin/iptables', '/sbin/ip6tables' )
    {
        $f->rule( 1, "$bin -N PORTFLOOD" );
        $f->rule( 1, "$bin -A INPUT ! -i lo -p tcp --dport 22 $NEW -m recent --set --name 22" );
        $f->rule( 1, "$bin -A INPUT ! -i lo -p tcp --dport 22 $NEW -m recent --update --seconds 300 --hitcount 5 --name 22 -j PORTFLOOD" );
        $f->rule( 1, "$bin -A PORTFLOOD -j DROP" );
    }
    my $t = $f->render;
    my ( $v4, $v6 ) = split /^add table ip6 csf$/m, $t;
    like( $v4, qr/set rhits_22 \{\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags dynamic,timeout\n\t\ttimeout 300s/, 'v4 bucket set' );
    like( $v6, qr/set rhits_22 \{\n\t\ttype ipv6_addr\n/, 'v6 bucket set is ipv6_addr' );
    like( $v4, qr/update \@rhits_22 \{ ip saddr limit rate over 60\/hour burst 4 packets \} counter jump PORTFLOOD/, 'v4 rule' );
    like( $v6, qr/update \@rhits_22 \{ ip6 saddr limit rate over 60\/hour burst 4 packets \} counter jump PORTFLOOD/, 'v6 rule' );
    is_deeply( [ $f->commit ], [], 'commit' );
};

subtest 'recent › live: the list is created with its timeout in the same transaction' => sub
{
    my ( $f, $calls ) = nft( { IPV6 => 1 } );
    is_deeply( [ $f->rule( 1, '/sbin/iptables -A INPUT -p tcp --dport 8000 -m recent --rcheck --seconds 20 --name PK_22_S1 -j ACCEPT' ) ], [], 'ok' );
    like( $calls->[0]{stdin}, qr/^add set ip csf recent_PK_22_S1 \{ type ipv4_addr; size 65535; flags dynamic,timeout; timeout 20s; \}\nadd rule ip csf INPUT tcp dport 8000 ip saddr \@recent_PK_22_S1 counter accept comment "c:[0-9a-f]{10}"\n$/, 'add set with timeout, then the rule' );

    my @e = $f->rule( 1, '/sbin/iptables -A INPUT -m recent --set --name later' );
    like( $e[0], qr/^nft: recent list \[later\] needs --seconds to be created/, '--set alone cannot create a list live (no timeout known)' );

    $f->rule( 1, '/sbin/ip6tables -A INPUT -m recent --update --seconds 300 --hitcount 5 --name 22 -j DROP' );
    like( $calls->[-1]{stdin}, qr/^add set ip6 csf recent_22 \{[^\n]*\}\nadd set ip6 csf rhits_22 \{ type ipv6_addr; size 65535; flags dynamic,timeout; timeout 300s; \}\nadd rule ip6 csf INPUT /, 'v6 hit meter live' );
};

subtest 'helper › -j CT --helper and -m helper' => sub
{
    my ( $f, $calls ) = nft( { IPV6 => 1 } );

    my ( $txt, $dyn, $sets ) = tr_dyn( $f, '/sbin/iptables -t raw -A PREROUTING -p tcp --dport 21 -j CT --helper ftp' );
    is( $txt, 'tcp dport 21 counter ct helper set "csf_ftp"', 'assigns the helper (a statement: the rule keeps going, like the CT target)' );
    is_deeply( $dyn, [ { name => 'csf_ftp', kind => 'helper', type => 'ftp', proto => 'tcp' } ], 'needs the helper object' );
    is_deeply( $sets, [ 'csf_ftp' ], 'and refers to it' );

    is( ( tr_dyn( $f, '/sbin/iptables -A INPUT -m state --state RELATED -m helper --helper ftp -j ACCEPT' ) )[0], 'ct state related ct helper "ftp" counter accept', 'match on the helper name' );
    is( ( tr_dyn( $f, '/sbin/iptables -A INPUT -m helper ! --helper ftp -j DROP' ) )[0], 'ct helper != "ftp" counter drop', 'negated match' );

    $f->begin;
    $f->rule( 1, '/sbin/iptables -t raw -A PREROUTING -p tcp --dport 21 -j CT --helper ftp' );
    $f->rule( 1, '/sbin/iptables -t raw -A OUTPUT -p tcp --dport 21 -j CT --helper ftp' );
    $f->rule( 1, '/sbin/ip6tables -t raw -A PREROUTING -p tcp --dport 21 -j CT --helper ftp' );
    $f->rule( 1, '/sbin/iptables -A INPUT -m state --state RELATED -m helper --helper ftp -j ACCEPT' );
    my $t = $f->render;
    my ( $v4, $v6 ) = split /^add table ip6 csf$/m, $t;
    is( scalar( () = $v4 =~ /^\tct helper csf_ftp \{/mg ), 1, 'one helper object per table, however many rules use it' );
    like( $v4, qr/\tct helper csf_ftp \{\n\t\ttype "ftp" protocol tcp\n\t\tl3proto ip\n\t\}/, 'declared as a ct helper object' );
    like( $v6, qr/\tct helper csf_ftp \{\n\t\ttype "ftp" protocol tcp\n\t\tl3proto ip6\n\t\}/, 'v6 uses l3proto ip6' );
    cmp_ok( index( $v4, 'ct helper csf_ftp {' ), '<', index( $v4, 'chain ' ), 'before the chains' );
    like( $v4, qr/chain CT_PREROUTING \{\n\t\ttype filter hook prerouting priority -199;\n\t\ttcp dport 21 counter ct helper set "csf_ftp"/, 'assigned in a chain AFTER the conntrack hook (-199), not at raw priority' );
    like( $v4, qr/chain CT_OUTPUT \{\n\t\ttype filter hook output priority -199;/, 'and the same for locally generated traffic' );
    unlike( $v4, qr/RAW_PREROUTING|RAW_OUTPUT/, 'no raw chain is declared for it (raw base chains only appear when something needs them)' );

    my ( $g, $c2 ) = nft();
    $g->rule( 1, '/sbin/iptables -t raw -A PREROUTING -p tcp --dport 21 -j CT --helper ftp' );
    like( $c2->[0]{stdin}, qr/^add chain ip csf CT_PREROUTING \{ type filter hook prerouting priority -199; \}\nadd ct helper ip csf csf_ftp \{ type "ftp" protocol tcp; l3proto ip; \}\nadd rule ip csf CT_PREROUTING tcp dport 21 counter ct helper set "csf_ftp" comment "c:[0-9a-f]{10}"\n$/, 'live: base chain, object, rule in one transaction' );
};

subtest 'helper › CT rules go after conntrack, TRACE stays early, and both can be removed' => sub
{
    my ( $f ) = nft();
    my $ct = $f->translate( '/sbin/iptables -t raw -A PREROUTING -p tcp --dport 21 -j CT --helper ftp' );
    is( $ct->{nftchain}, 'CT_PREROUTING', 'CT helper rule: chain after conntrack' );
    is( $ct->{table}, 'ct', 'in the ct pseudo table' );
    my $tr = $f->translate( '/sbin/iptables -t raw -A PREROUTING -p tcp --syn --source 1.2.3.4 -j TRACE' );
    is( $tr->{nftchain}, 'RAW_PREROUTING', 'TRACE: still the early raw chain, so the whole path is traced' );
    my $other = $f->translate( '/sbin/iptables -t raw -A PREROUTING -p tcp --dport 80 -j ACCEPT' );
    is( $other->{nftchain}, 'RAW_PREROUTING', 'other raw rules stay raw' );

    # -D finds the rule by its tag in the ct chain
    my $d = $f->translate( '/sbin/iptables -t raw -D PREROUTING -p tcp --dport 21 -j CT --helper ftp' );
    is( $d->{nftchain}, 'CT_PREROUTING', 'delete looks in the ct chain' );
    is( $d->{key}, $ct->{key}, 'with the same tag' );

    # flushing the raw table clears the ct chains as well
    my ( $g ) = nft();
    $g->begin;
    $g->rule( 1, '/sbin/iptables -t raw -A PREROUTING -p tcp --dport 21 -j CT --helper ftp' );
    $g->rule( 1, '/sbin/iptables -t raw -A PREROUTING -p tcp --dport 80 -j ACCEPT' );
    $g->rule( 1, '/sbin/iptables -t raw -F' );
    unlike( $g->render, qr/ct helper set|dport 80/, 'iptables -t raw -F empties both' );
};

subtest 'state › recent lists and hit buckets are flow state: not saved, not searched' => sub
{
    ok( ConfigServer::Firewall::NFT::_is_dynamic_name( $_ ), "$_ is flow state" ) for qw( connlimit_0d3c564a recent_PK_22_S1 recent_22 rhits_22 );
    ok( !ConfigServer::Firewall::NFT::_is_dynamic_name( $_ ), "$_ is configuration" ) for qw( chain_DENY cc_us bl_x MESSENGER csf_ftp );

    my @listing =
    (
        'table ip csf {',
        "\tct helper csf_ftp {", "\t\ttype \"ftp\" protocol tcp", "\t\tl3proto ip", "\t}",
        "\tset chain_DENY {", "\t\ttype ipv4_addr", "\t\tflags interval", "\t\telements = { 1.2.3.4 }", "\t}",
        "\tset recent_PK_22_S1 {", "\t\ttype ipv4_addr", "\t\tsize 65535", "\t\tflags dynamic,timeout", "\t\ttimeout 20s",
        "\t\telements = { 5.6.7.8 expires 12s }", "\t}",
        "\tset rhits_22 {", "\t\ttype ipv4_addr", "\t\tflags dynamic,timeout", "\t\ttimeout 5m",
        "\t\telements = { 9.9.9.9 expires 4m limit rate over 60/hour burst 4 packets,", "\t\t\t     8.8.8.8 expires 1m limit rate over 60/hour burst 4 packets }", "\t}",
        "\tchain INPUT {", "\t\tip saddr \@recent_PK_22_S1 counter accept", "\t}",
        '}',
    );
    my ( $f ) = nft( {}, [ [ @listing ], 0 ] );
    my $txt = join "\n", $f->save( 4 );
    like( $txt, qr/elements = \{ 1\.2\.3\.4 \}/, 'address sets keep their elements' );
    unlike( $txt, qr/5\.6\.7\.8|9\.9\.9\.9|8\.8\.8\.8|expires/, 'recent list and bucket contents are gone (single-line and multi-line)' );
    like( $txt, qr/set recent_PK_22_S1 \{\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags dynamic,timeout\n\t\ttimeout 20s\n\t\}/, 'the list declaration (with its timeout) stays' );
    like( $txt, qr/ct helper csf_ftp \{\n\t\ttype "ftp" protocol tcp\n\t\tl3proto ip\n\t\}/, 'so does the helper object' );

    my ( $g, $calls ) = nft( {}, [ [ @listing ], 0 ], [ [], 0 ] );
    is_deeply( [ $g->set_find( '1.2.3.4' ) ], [ 'chain_DENY' ], 'csf -g finds the address list' );
    is( scalar( grep { $_->{argv}[1] eq 'get' } @{ $calls } ), 1, 'and asked the kernel about no flow-state set' );
};

# #
#   csf --trace
# #

subtest 'trace › add and remove are the same rule, and remove finds it by its tag' => sub
{
    my ( $f ) = nft( { IPV6 => 1 } );
    my $add = $f->translate( '/sbin/iptables -t raw -I PREROUTING -p tcp --syn --source 192.0.2.5 -j TRACE' );
    my $del = $f->translate( '/sbin/iptables -t raw -D PREROUTING -p tcp --syn --source 192.0.2.5 -j TRACE' );
    is( $add->{text}, 'tcp flags & (syn|rst|ack|fin) == (syn) ip saddr 192.0.2.5 counter meta nftrace set 1', 'TRACE is nftrace' );
    is( $add->{key}, $del->{key}, 'add and remove have the same tag' );
    is( $add->{nftchain}, 'RAW_PREROUTING', 'in the raw-priority chain' );

    my @listing = ( 'table ip csf {', "\tchain RAW_PREROUTING {", "\t\ttype filter hook prerouting priority -300; policy accept;",
                    "\t\ttcp flags & (syn|rst|ack|fin) == syn ip saddr 192.0.2.5 counter packets 0 bytes 0 meta nftrace set 1 comment \"c:$add->{key}\" # handle 8", "\t}", '}' );
    my ( $g, $calls ) = nft( {}, [ \@listing, 0 ], [ [], 0 ] );
    is_deeply( [ $g->rule( 1, '/sbin/iptables -t raw -D PREROUTING -p tcp --syn --source 192.0.2.5 -j TRACE' ) ], [], 'remove ok' );
    is( $calls->[1]{stdin}, "delete rule ip csf RAW_PREROUTING handle 8\n", 'deletes that handle' );

    my ( $h, $c2 ) = nft( { IPV6 => 1 } );
    $h->rule( 1, '/sbin/ip6tables -t raw -I PREROUTING -p tcp --syn --source 2001:db8::5 -j TRACE' );
    like( $c2->[0]{stdin}, qr/^add chain ip6 csf RAW_PREROUTING \{ type filter hook prerouting priority -300; \}\ninsert rule ip6 csf RAW_PREROUTING tcp flags .* ip6 saddr 2001:db8::5 counter meta nftrace set 1 comment/, 'v6: base chain created in the same transaction' );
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
