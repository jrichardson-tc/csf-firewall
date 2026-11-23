#!/usr/bin/perl
# Real-kernel check of the csfpre/csfpost porting advice in docs/nftables/05-phase5-ui-cli.md, on a test box, as root:
# a user's own nft table next to csf's table.
#
#   perl nft-usertable-coexist.pl
#
# Two scratch tables stand in for csf's (`ip csftest_cs`, input hook, priority 0, like csf's INPUT chain) and the
# user's (`inet csftest_user`, loaded from a file the way a csfpost.sh script would). Claims checked:
#   1. an `accept` in the user's table does not override a `drop` in csf's table, at a lower priority number or higher
#   2. a lower priority number sees the packets first, a higher one never sees what csf already dropped
#   3. a `drop` in the user's table at a lower priority number wins over csf accepting
#   4. the recipe "delete the table, then nft -f" can be run twice without duplicating rules
#   5. rebuilding (deleting and re-adding) csf's table leaves the user's table alone
#
# Blast radius: every rule in both hooked chains is limited to `iifname "lo"` and one high test port, so only
# loopback traffic to 54601/54602 can match. Both tables are deleted on exit, also on die/Ctrl-C.
use strict; use warnings;
use IPC::Open3; use Symbol 'gensym'; use File::Temp qw(tempfile);
use IO::Socket::IP; use IO::Select; use POSIX ();
use Time::HiRes qw(sleep);
my $PARENT = $$;
my $NFT = '/usr/sbin/nft';
my ( $CS, $US ) = ( 'csftest_cs', 'csftest_user' );
my ( $P1, $P2 ) = ( 54601, 54602 );
my ( $fail, $n ) = ( 0, 0 );
my @kids;

sub raw { my ( @a ) = @_; my $err = gensym; my $pid = open3( my $w, my $r, $err, $NFT, @a ); close $w;
          my $o = do { local $/; <$r> } // ''; my $e = do { local $/; <$err> } // ''; waitpid $pid, 0; return ( $o . $e, $? >> 8 ) }
sub ok($$;$) { my ( $name, $cond, $detail ) = @_; $n++; if ( $cond ) { print "PASS  $name\n" } else { $fail++; print "FAIL  $name\n"; print "      $detail\n" if defined $detail } }

sub cleanup { kill 'TERM', @kids if @kids; @kids = (); raw( 'delete', 'table', 'ip', $CS ); raw( 'delete', 'table', 'inet', $US ) }
END { POSIX::_exit( 0 ) if $$ != $PARENT; my $rc = $?; cleanup(); my ( $t ) = raw( 'list', 'tables' ); print "CLEANUP: scratch tables left: ", ( $t =~ /csftest_/ ? "YES" : "none" ), "\n"; $? = $rc }
$SIG{INT} = $SIG{TERM} = sub { exit 2 };
{ my ( $t ) = raw( 'list', 'tables' ); die "scratch tables already exist" if $t =~ /csftest_/ }

# the only way anything is loaded: a script, checked for scope, written to a file, then `nft -f file`
sub load
{
    my ( $script ) = @_;
    my @hooked = $script =~ /^\s*type \w+ hook (\w+) priority/mg;
    die "SAFETY: only input hooks allowed" if grep { $_ ne 'input' } @hooked;
    for my $line ( split /\n/, $script )
    {
        next if $line =~ /^\s*type \w+ hook/;
        next unless $line =~ /\b(?:accept|drop|counter)\b/;
        die "SAFETY: unscoped rule: $line" unless $line =~ /iifname "lo" tcp dport (?:$P1|$P2)\b/;
    }
    die "SAFETY: foreign table" if grep { $_ ne $CS and $_ ne $US } $script =~ /\btable\s+(?:ip6?|inet)\s+(\S+)/g;
    my ( $fh, $file ) = tempfile( UNLINK => 1 ); print $fh $script; close $fh;
    return raw( '-f', $file );
}
sub csf_table { my ( $verdict, $port ) = @_;
    return "table ip $CS {\n\tchain INPUT {\n\t\ttype filter hook input priority 0; policy accept;\n\t\tiifname \"lo\" tcp dport $port $verdict\n\t}\n}\n" }
sub user_table { my ( $prio, $verdict, $port ) = @_;
    return "table inet $US {\n\tchain input {\n\t\ttype filter hook input priority $prio; policy accept;\n\t\tiifname \"lo\" tcp dport $port counter $verdict\n\t}\n}\n" }
sub user_packets { my ( $o ) = raw( 'list', 'table', 'inet', $US ); return $o =~ /counter packets (\d+)/ ? $1 : -1 }
sub rules_in_user_table { my ( $o ) = raw( 'list', 'table', 'inet', $US ); return scalar( () = $o =~ /counter packets/g ) }

# listeners that close their side of every connection
for my $port ( $P1, $P2 )
{
    my $l = IO::Socket::IP->new( LocalAddr => '127.0.0.1', LocalPort => $port, Listen => 16, ReuseAddr => 1 ) or die "listen $port: $!";
    my $pid = fork; die unless defined $pid;
    if ( !$pid ) { $SIG{TERM} = sub { POSIX::_exit( 0 ) }; my $sel = IO::Select->new( $l ); while ( 1 ) { for my $f ( $sel->can_read( 0.3 ) ) { my $c = $f->accept or next; close $c } } }
    push @kids, $pid; close $l;
}
sleep 0.3;
sub try_connect { my ( $port ) = @_; my $s = IO::Socket::IP->new( PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'tcp', Timeout => 0.6 ); close $s if $s; return $s ? 1 : 0 }

ok( 'control: port open with no tables', try_connect( $P1 ) );

# 1/2: csf drops P1
my ( $o, $rc ) = load( csf_table( 'drop', $P1 ) ); ok( 'load csf-like table', $rc == 0, $o );
ok( 'csf-like table drops the port', !try_connect( $P1 ) );

# user accept at a LOWER number (runs first)
( $o, $rc ) = load( user_table( -10, 'accept', $P1 ) ); ok( 'load user table at priority -10 (accept)', $rc == 0, $o );
ok( 'user accept at -10 does not override csf drop', !try_connect( $P1 ) );
ok( 'user table at -10 saw the packets (counter > 0)', user_packets() > 0, 'counter ' . user_packets() );

# user accept at a HIGHER number (runs after csf)
raw( 'delete', 'table', 'inet', $US );
( $o, $rc ) = load( user_table( 10, 'accept', $P1 ) ); ok( 'load user table at priority +10 (accept)', $rc == 0, $o );
ok( 'user accept at +10 does not override csf drop', !try_connect( $P1 ) );
ok( 'user table at +10 never saw the dropped packets (counter 0)', user_packets() == 0, 'counter ' . user_packets() );

# 3: csf accepts P2, user drops it first
raw( 'delete', 'table', 'inet', $US ); raw( 'delete', 'table', 'ip', $CS );
( $o, $rc ) = load( csf_table( 'accept', $P2 ) . user_table( -10, 'drop', $P2 ) ); ok( 'load csf accept + user drop at -10', $rc == 0, $o );
ok( 'user drop at -10 wins over csf accept', !try_connect( $P2 ) );
raw( 'delete', 'table', 'inet', $US );
ok( 'without the user drop, csf accept lets it through', try_connect( $P2 ) );

# 4: the recipe, twice
{
    my $recipe = user_table( -10, 'accept', $P1 );
    for my $run ( 1 .. 2 )
    {
        raw( 'delete', 'table', 'inet', $US );          # `nft delete table inet myrules 2>/dev/null`
        ( $o, $rc ) = load( $recipe ); ok( "recipe run $run loads", $rc == 0, $o );
    }
    ok( 'recipe run twice leaves exactly one rule', rules_in_user_table() == 1, 'rules ' . rules_in_user_table() );
    ( $o, $rc ) = load( $recipe );    # without the delete line
    ok( 'control: without the delete line a second load adds a duplicate rule', rules_in_user_table() == 2, 'rules ' . rules_in_user_table() );
}

# 5: csf rebuilds its table; the user's table survives
{
    raw( 'delete', 'table', 'inet', $US ); load( user_table( -10, 'accept', $P1 ) );
    raw( 'delete', 'table', 'ip', $CS );
    ( $o, $rc ) = load( csf_table( 'drop', $P1 ) );       # csf -r: delete its table, add it again
    my ( $t ) = raw( 'list', 'tables' );
    ok( 'rebuilding csf-like table leaves the user table in place', $t =~ /inet \Q$US\E/ && $rc == 0, $t );
    ok( 'and csf-like table still drops', !try_connect( $P1 ) );
}

print "\n$n checks, $fail failed\n";
exit( $fail ? 1 : 0 );
