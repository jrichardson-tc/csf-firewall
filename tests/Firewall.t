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
#   Test › ConfigServer::Firewall (factory + backends)
#
#   No root and no firewall tools are needed: every tool invocation goes
#   through an injected runner that records what would have been executed.
#
#   The IPTables expectations below are the commands csf.pl and lfd.pl built
#   inline BEFORE the backend extraction. If one of these fails, the refactor
#   has changed what reaches iptables/ipset.
#
#   USAGE (from the repo root):
#       prove -Isrc -v tests/Firewall.t
# #

use strict;
use warnings;
use FindBin;
use File::Temp qw( tempdir );
use Test::More;

use lib "$FindBin::Bin/../src";

use ConfigServer::Firewall;
use ConfigServer::Firewall::Base;

# #
#   Helpers
# #

my %CFG =
(
    IPTABLES            => '/sbin/iptables',
    IP6TABLES           => '/sbin/ip6tables',
    IPTABLES_SAVE       => '/sbin/iptables-save',
    IP6TABLES_SAVE      => '/sbin/ip6tables-save',
    IPTABLES_RESTORE    => '/sbin/iptables-restore',
    IP6TABLES_RESTORE   => '/sbin/ip6tables-restore',
    IPSET               => '/usr/sbin/ipset',
    IPTABLESWAIT        => '',
    LF_IPSET_HASHSIZE   => 1024,
    LF_IPSET_MAXELEM    => 65536,
);

# runner that records calls and replays canned output
sub make_runner
{
    my ( $calls, @replies ) = @_;

    return sub
    {
        my ( $argv, $stdin ) = @_;
        push @{ $calls }, { argv => [ @{ $argv } ], stdin => $stdin };
        my $reply = shift @replies;
        return ( $reply ? @{ $reply } : ( [], 0 ) );
    };
}

sub ipt
{
    my ( %over ) = @_;
    my @calls;
    my $fw = ConfigServer::Firewall->new( { %CFG, FIREWALL_BACKEND => 'iptables', %over }, runner => make_runner( \@calls ) );
    return ( $fw, \@calls );
}

# #
#   Factory
# #

subtest 'factory › backend selection' => sub
{
    is( ConfigServer::Firewall->normalize( undef ),         'iptables', 'undef -> iptables (old csf.conf without the option)' );
    is( ConfigServer::Firewall->normalize( '' ),            'iptables', 'empty -> iptables' );
    is( ConfigServer::Firewall->normalize( ' IPTables ' ),  'iptables', 'case and whitespace insensitive' );
    is( ConfigServer::Firewall->normalize( 'nft' ),         'nft',      'nft' );
    is( ConfigServer::Firewall->normalize( 'nftables' ),    'nft',      'nftables alias' );
    is( ConfigServer::Firewall->normalize( 'pf' ),          undef,      'unknown backend rejected' );

    my $fw = ConfigServer::Firewall->new( { %CFG } );
    isa_ok( $fw, 'ConfigServer::Firewall::IPTables', 'missing FIREWALL_BACKEND defaults to iptables' );

    $fw = ConfigServer::Firewall->new( { %CFG, FIREWALL_BACKEND => 'nftables' } );
    isa_ok( $fw, 'ConfigServer::Firewall::NFT', 'FIREWALL_BACKEND=nftables' );

    eval { ConfigServer::Firewall->new( { %CFG, FIREWALL_BACKEND => 'bogus' } ) };
    like( $@, qr/Invalid FIREWALL_BACKEND \[bogus\]/, 'bogus backend croaks with a useful message' );

    eval { ConfigServer::Firewall->new( 'not a hash' ) };
    like( $@, qr/requires a config hashref/, 'non-hashref config croaks' );
};

subtest 'interface › every backend provides the full contract' => sub
{
    my @iface = ConfigServer::Firewall::Base->interface;
    ok( scalar @iface > 10, 'interface lists methods (' . scalar( @iface ) . ')' );

    for my $b ( qw( iptables nft ) )
    {
        my $fw = ConfigServer::Firewall->new( { %CFG, FIREWALL_BACKEND => $b } );
        can_ok( $fw, @iface, qw( name label implemented lock unlock ) );
    }

    my $ipt = ConfigServer::Firewall->new( { %CFG, FIREWALL_BACKEND => 'iptables' } );
    ok( $ipt->implemented,  'iptables backend is implemented' );
    is( $ipt->name,  'iptables', 'iptables name' );
    is( $ipt->label, 'iptables', 'iptables label' );

    my $nft = ConfigServer::Firewall->new( { %CFG, FIREWALL_BACKEND => 'nft' } );
    ok( $nft->implemented, 'nft backend is implemented (Phase 2); csf start no longer refuses it' );
    is( $nft->name,  'nft',      'nft name' );
    is( $nft->label, 'nftables', 'nft label' );

    # the set operations are Phase 3: until then they must fail loudly, never silently
    for my $m ( qw( set_create set_load set_add set_del set_swap set_flush ) )
    {
        eval { $nft->$m( 'x', 'y', [] ) };
        like( $@, qr/nftables backend: \Q$m\E\(\) is not implemented yet/, "nft->$m fails loudly, never silently" );
    }

    # the base class stubs must also fail loudly for a backend that forgets a method
    my $bare = ConfigServer::Firewall::Base->new( { %CFG } );
    eval { $bare->set_add( 'a', 'b' ) };
    like( $@, qr/must implement set_add/, 'base stub croaks' );
};

subtest 'nft › available() checks the binary' => sub
{
    my $nft = ConfigServer::Firewall->new( { %CFG, FIREWALL_BACKEND => 'nft', NFT => '/bin/sh' } );
    ok( $nft->available, 'executable NFT path -> available' );

    $nft = ConfigServer::Firewall->new( { %CFG, FIREWALL_BACKEND => 'nft', NFT => '/nonexistent/nft' } );
    ok( !$nft->available, 'missing path -> not available' );

    $nft = ConfigServer::Firewall->new( { %CFG, FIREWALL_BACKEND => 'nft' } );
    ok( !$nft->available, 'unset NFT -> not available' );
};

# #
#   IPTables backend › ipset
# #

subtest 'iptables › set_create' => sub
{
    my ( $fw, $calls ) = ipt();
    is( $fw->set_create( 'chain_DENY' ), '', 'success returns empty string' );
    is_deeply( $calls->[0]{argv},
        [ qw( /usr/sbin/ipset create -exist chain_DENY hash:net family inet hashsize 1024 maxelem 65536 ) ],
        'IPv4 set command line is unchanged' );
    ok( !defined $calls->[0]{stdin}, 'nothing on stdin' );

    $fw->set_create( 'bl_6_FOO' );
    is_deeply( $calls->[1]{argv},
        [ qw( /usr/sbin/ipset create -exist bl_6_FOO hash:net family inet6 hashsize 1024 maxelem 65536 ) ],
        'a _6 set name selects family inet6' );

    my @c;
    my $e = ConfigServer::Firewall->new( { %CFG }, runner => make_runner( \@c, [ [ 'ipset v7.1: Syntax error' ], 1 ] ) );
    is( $e->set_create( 'x' ), 'ipset v7.1: Syntax error', 'ipset error text is returned for the caller to log' );

    @c = ();
    $e = ConfigServer::Firewall->new( { %CFG }, runner => make_runner( \@c, [ [ 'something else' ], 0 ] ) );
    is( $e->set_create( 'x' ), '', 'output not starting with "ipset" is not treated as an error (as before)' );
};

subtest 'iptables › set_load' => sub
{
    my ( $fw, $calls ) = ipt();
    $fw->set_load( [ 'add -exist cc_us 1.2.3.0/24', 'add -exist cc_us 5.6.7.0/24' ] );
    is_deeply( $calls->[0]{argv}, [ qw( /usr/sbin/ipset restore ) ], 'ipset restore' );
    is( $calls->[0]{stdin}, "add -exist cc_us 1.2.3.0/24\nadd -exist cc_us 5.6.7.0/24\n", 'entries joined with newline, trailing newline' );

    $fw->set_load( [ 'add new_6_CXS_A 2001:db8::/32' ], create_set => 'new_6_CXS_A' );
    is( $calls->[1]{stdin},
        "create -exist new_6_CXS_A hash:net family inet6 hashsize 1024 maxelem 65536\nadd new_6_CXS_A 2001:db8::/32\n",
        'create_set prepends the lfd-style create line (family from name)' );

    $fw->set_load( [ 'add new_foo 1.1.1.1' ], create_set => 'new_foo' );
    like( $calls->[2]{stdin}, qr/^create -exist new_foo hash:net family inet hashsize/, 'IPv4 create line' );
};

subtest 'iptables › set_add / set_del / set_flush / set_save' => sub
{
    my ( $fw, $calls ) = ipt();

    $fw->set_add( 'chain_DENY', '1.2.3.4' );
    is_deeply( $calls->[0]{argv}, [ qw( /usr/sbin/ipset add -exist chain_DENY 1.2.3.4 ) ], 'set_add' );

    $fw->set_del( 'chain_DENY', '1.2.3.4' );
    is_deeply( $calls->[1]{argv}, [ qw( /usr/sbin/ipset del chain_DENY 1.2.3.4 ) ], 'set_del (no -exist, as before)' );

    $fw->set_flush( 'chain_DENY' );
    is_deeply( $calls->[2]{argv}, [ qw( /usr/sbin/ipset flush chain_DENY ) ], 'set_flush' );

    my @c;
    my $s = ConfigServer::Firewall->new( { %CFG }, runner => make_runner( \@c, [ [ 'create a hash:net', 'add a 1.1.1.1' ], 0 ] ) );
    is_deeply( [ $s->set_save ], [ 'create a hash:net', 'add a 1.1.1.1' ], 'set_save returns lines' );
    is_deeply( $c[0]{argv}, [ qw( /usr/sbin/ipset save ) ], 'ipset save' );
};

subtest 'iptables › set_swap runs swap, flush, destroy in order and reports each' => sub
{
    my @c;
    my $fw = ConfigServer::Firewall->new( { %CFG },
        runner => make_runner( \@c, [ [], 0 ], [ [ 'ipset v7: flush failed' ], 1 ], [ [], 0 ] ) );

    my @errs = $fw->set_swap( 'new_CXS_A', 'CXS_A' );
    is_deeply( [ map { $_->{argv} } @c ],
        [
            [ qw( /usr/sbin/ipset swap new_CXS_A CXS_A ) ],
            [ qw( /usr/sbin/ipset flush new_CXS_A ) ],
            [ qw( /usr/sbin/ipset destroy new_CXS_A ) ],
        ], 'three commands, in the original order, all against $from for flush/destroy' );
    is_deeply( \@errs, [ '', 'ipset v7: flush failed', '' ], 'per-step errors preserved' );
};

# #
#   IPTables backend › FASTSTART batch + persistence
# #

subtest 'iptables › restore_batch' => sub
{
    my ( $fw, $calls ) = ipt();

    $fw->restore_batch( 4, 'filter', [ '-A INPUT -j ACCEPT', '-A INPUT -j DROP' ] );
    is_deeply( $calls->[0]{argv}, [ '/sbin/iptables-restore  -n' ], 'IPv4 filter: command is the single string csf used (double space when no --wait)' );
    is( $calls->[0]{stdin}, "*filter\n-A INPUT -j ACCEPT\n-A INPUT -j DROP\nCOMMIT\n", 'stdin framing is unchanged' );

    $fw->restore_batch( 4, 'nat', [ '-A PREROUTING -j X' ] );
    like( $calls->[1]{stdin}, qr/^\*nat\n/, 'nat table header' );

    $fw->restore_batch( 6, 'filter', [ '-A INPUT -j ACCEPT' ] );
    is_deeply( $calls->[2]{argv}, [ '/sbin/ip6tables-restore  -n' ], 'IPv6 uses ip6tables-restore' );

    my ( $w, $wc ) = ipt( IPTABLESWAIT => '--wait' );
    $w->restore_batch( 4, 'filter', [ 'x' ] );
    is_deeply( $wc->[0]{argv}, [ '/sbin/iptables-restore --wait -n' ], 'IPTABLESWAIT is interpolated' );

    my @c;
    my $e = ConfigServer::Firewall->new( { %CFG },
        runner => make_runner( \@c, [ [ '# Warning: iptables-legacy tables present, use iptables-legacy to see them', 'iptables-restore: line 2 failed', 'Error occurred at line: 2' ], 1 ] ) );
    my @r = $e->restore_batch( 4, 'filter', [ 'a', 'b' ] );
    is_deeply( \@r, [ 'iptables-restore: line 2 failed', 'Error occurred at line: 2' ], 'legacy warning removed so callers can index results[0]/[1]' );
};

subtest 'iptables › save / restore / can_save' => sub
{
    my @c;
    my $fw = ConfigServer::Firewall->new( { %CFG },
        runner => make_runner( \@c, [ [ '# Warning: iptables-legacy tables present', '*filter', 'COMMIT' ], 0 ], [ [], 0 ], [ ['*filter'], 0 ] ) );

    is_deeply( [ $fw->save( 4 ) ], [ '*filter', 'COMMIT' ], 'save strips legacy warning (it must not be written into the saved file)' );
    is_deeply( $c[0]{argv}, [ '/sbin/iptables-save' ], 'iptables-save' );

    $fw->restore( 4, [ '*filter', 'COMMIT' ] );
    is_deeply( $c[1]{argv}, [ '/sbin/iptables-restore' ], 'restore uses bare iptables-restore (no --wait / -n), as doinitup did' );
    is( $c[1]{stdin}, "*filter\nCOMMIT\n", 'restore stdin' );

    $fw->save( 6 );
    is_deeply( $c[2]{argv}, [ '/sbin/ip6tables-save' ], 'ip6tables-save' );

    my $x = ConfigServer::Firewall->new( { %CFG, IPTABLES_SAVE => '/bin/true', IP6TABLES_SAVE => '/nonexistent' } );
    ok(  $x->can_save( 4 ), 'can_save(4) true for executable' );
    ok( !$x->can_save( 6 ), 'can_save(6) false for missing binary' );

    my $y = ConfigServer::Firewall->new( { %CFG, IPSET => '/bin/true' } );
    ok(  $y->set_available, 'set_available true' );
    $y = ConfigServer::Firewall->new( { %CFG, IPSET => '/nonexistent' } );
    ok( !$y->set_available, 'set_available false' );
};

# #
#   IPTables backend › liveness
# #

subtest 'iptables › loaded_cmd / loaded_state' => sub
{
    my ( $fw ) = ipt();
    is( $fw->loaded_cmd, '/sbin/iptables  -L LOCALINPUT -n', 'matches the string lfd csfcheck built (double space preserved)' );

    my ( $w ) = ipt( IPTABLESWAIT => '--wait' );
    is( $w->loaded_cmd, '/sbin/iptables --wait -L LOCALINPUT -n', 'with --wait' );

    is( $fw->loaded_state( 'Chain LOCALINPUT (1 references)', 'target prot opt' ), 'loaded', 'chain present' );
    is( $fw->loaded_state( '# Warning: iptables-legacy tables present', 'Chain LOCALINPUT (1 references)' ), 'loaded', 'legacy warning ignored' );
    is( $fw->loaded_state( "iptables: No chain/target/match by that name." ), 'missing', 'chain missing -> csf must be restarted' );
    is( $fw->loaded_state( ), 'missing', 'no output -> missing' );
    is( $fw->loaded_state( 'Another app is currently holding the xtables lock; still 1s 0us time ahead to have a chance to grab the lock...' ), 'locked', 'xtables lock' );
};

# #
#   Command lock
# #

subtest 'base › lock / unlock' => sub
{
    my $dir  = tempdir( CLEANUP => 1 );
    my $file = "$dir/command.lock";
    my $fw   = ConfigServer::Firewall->new( { %CFG }, lock_file => $file );

    ok( $fw->lock, 'lock acquired' );
    ok( -e $file,  'lock file created' );
    open( my $in, '<', $file ) or die $!;
    my $pid = <$in>;
    close $in;
    is( $pid, $$, 'lock file holds our pid' );

    # a second handle must not get the lock while we hold it
    open( my $other, '<', $file ) or die $!;
    ok( !flock( $other, Fcntl::LOCK_EX() | Fcntl::LOCK_NB() ), 'exclusive lock is really held' );

    $fw->unlock;
    ok( flock( $other, Fcntl::LOCK_EX() | Fcntl::LOCK_NB() ), 'released after unlock' );
    close $other;

    ok( $fw->unlock, 'unlock when not locked is harmless' );
};

# #
#   Default runner (real processes, harmless commands)
# #

subtest 'base › default runner' => sub
{
    my ( $out, $st ) = ConfigServer::Firewall::Base::_default_runner( [ 'echo', 'hello' ], undef );
    is_deeply( $out, [ 'hello' ], 'captures and chomps stdout' );
    is( $st, 0, 'exit status 0' );

    ( $out, $st ) = ConfigServer::Firewall::Base::_default_runner( [ 'cat' ], "a\nb\n" );
    is_deeply( $out, [ 'a', 'b' ], 'feeds stdin' );

    ( $out, $st ) = ConfigServer::Firewall::Base::_default_runner( [ 'sh', '-c', 'echo err 1>&2; exit 3' ], undef );
    is_deeply( $out, [ 'err' ], 'stderr is merged into the output (as open3 did before)' );
    is( $st >> 8, 3, 'exit code preserved' );

    ( $out, $st ) = ConfigServer::Firewall::Base::_default_runner( [ '/nonexistent/binary' ], undef );
    is( $st, -1, 'unrunnable command reports -1' );
    like( $out->[0], qr/Unable to execute/, 'and a readable message instead of dying' );
};

done_testing( );
