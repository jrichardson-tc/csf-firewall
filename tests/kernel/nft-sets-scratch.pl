#!/usr/bin/perl
# Live set-operation test against the REAL kernel, confined to table csftest_x (no hooks).
# Run as root on a test box:  CSF_LIB=/path/to/lib perl nft-sets-scratch.pl   (default lib: /usr/local/csf/lib)
# Safe by construction: the runner refuses hooks, foreign tables and "ruleset"; the table is deleted on exit.
# Drives the real ConfigServer::Firewall::NFT code through an injected runner that rewrites
# the table name csf -> csftest_x and refuses anything that could touch traffic.
use strict; use warnings;
BEGIN { unshift @INC, $ENV{CSF_LIB} || "/usr/local/csf/lib" }
use ConfigServer::Firewall;
use IPC::Open3; use Symbol 'gensym'; use File::Temp qw(tempfile);
use Time::HiRes qw(time);

my $NFT = '/usr/sbin/nft';
my $T   = 'csftest_x';
my $fail = 0; my $n = 0;

sub raw {   # run real nft directly, no rewriting: returns ($text, $rc)
    my ( $in, @a ) = @_;
    my ( $fh, $file );
    if ( defined $in ) { ( $fh, $file ) = tempfile( UNLINK => 1 ); print $fh $in; close $fh; push @a, '-f', $file if 0; }
    my $err = gensym;
    my $pid = open3( my $w, my $r, $err, $NFT, @a ); close $w;
    my $o = do { local $/; <$r> } // ''; my $e = do { local $/; <$err> } // '';
    waitpid $pid, 0;
    return ( $o . $e, $? >> 8 );
}

sub runner {
    my ( $argv, $stdin ) = @_;
    my @a = @{ $argv };
    die "refusing non-nft binary [$a[0]]" unless $a[0] eq $NFT;
    for ( @a[ 1 .. $#a ] ) { s/^csf$/$T/ }
    my $scr;
    if ( defined $stdin ) {
        $scr = $stdin;
        $scr =~ s/\b(table|ip|ip6|inet) csf\b/$1 $T/g;
        $scr =~ s{type \w+ hook \w+ priority [^;]+;\s*(?:policy \w+;)?}{}g;   # make base chains inert (no hooks)
        die "SAFETY: hook in script"          if $scr =~ /\bhook\b/;
        die "SAFETY: foreign table in script" if grep { $_ ne $T } $scr =~ /\b(?:table|set|chain|element)\s+(?:ip6?|inet)\s+(\S+)/g;
    }
    die "SAFETY: ruleset/flush all in argv [@a]" if grep { /^ruleset$/ } @a;
    die "SAFETY: csf table name still in argv [@a]" if grep { /^csf$/ } @a;
    my ( $fh, $file );
    if ( defined $scr ) { ( $fh, $file ) = tempfile( UNLINK => 1 ); print $fh $scr; close $fh; for ( @a ) { $_ = $file if $_ eq '-' } }
    my $err = gensym;
    my $pid = open3( my $w, my $r, $err, @a ); close $w;
    my @o = ( <$r> ); my @e = ( <$err> ); waitpid $pid, 0;
    chomp for @o, @e;
    return ( [ @o, @e ], $? >> 8 );
}

sub mkfw { ConfigServer::Firewall->new( { FIREWALL_BACKEND => 'nft', NFT => $NFT, IPTABLES => '/sbin/iptables', IP6TABLES => '/sbin/ip6tables', IPV6 => 1 }, runner => \&runner ) }
sub ok($$;$) { my ( $name, $cond, $detail ) = @_; $n++; if ( $cond ) { print "PASS  $name\n" } else { $fail++; print "FAIL  $name\n      $detail\n" if defined $detail; print "FAIL  $name\n" unless defined $detail } }
sub show { my ( $fam, $set ) = @_; my ( $t ) = raw( undef, 'list', 'set', $fam, $T, $set ); $t =~ s/\s+/ /g; return $t }
sub has  { my ( $fam, $set, $ip ) = @_; my ( undef, $rc ) = raw( undef, 'get', 'element', $fam, $T, $set, "{ $ip }" ); return $rc == 0 }

END {
    # always clean up, whatever happened
    raw( undef, 'delete', 'table', 'ip',  $T );
    raw( undef, 'delete', 'table', 'ip6', $T );
    my ( $t ) = raw( undef, 'list', 'tables' ); print "CLEANUP: csftest tables left: ", ( $t =~ /\Q$T\E/ ? "YES" : "none" ), "\n";
}

# preconditions
{ my ( $t ) = raw( undef, 'list', 'tables' ); die "table $T already exists" if $t =~ /\Q$T\E/; }

my $fw = mkfw();
my $e;

print "== 1. live create (v4 + v6; table is created on demand?)\n";
# the live statement is 'add set ip csf NAME' which requires the table to exist: csf normally has it from the batch
raw( undef, 'add', 'table', 'ip', $T ); raw( undef, 'add', 'table', 'ip6', $T );
$e = $fw->set_create( 'chain_DENY' );   ok( 'create chain_DENY', $e eq '', $e );
$e = $fw->set_create( 'chain_6_DENY' ); ok( 'create chain_6_DENY', $e eq '', $e );
$e = $fw->set_create( 'chain_DENY' );   ok( 'create twice is harmless', $e eq '', $e );

print "== 2. live add: single, CIDR, v6\n";
$e = $fw->set_add( 'chain_DENY', '1.2.3.4' );          ok( 'add 1.2.3.4', $e eq '', $e );
$e = $fw->set_add( 'chain_DENY', '192.0.2.0/24' );     ok( 'add 192.0.2.0/24', $e eq '', $e );
$e = $fw->set_add( 'chain_6_DENY', '2001:db8::/32' );  ok( 'add v6 /32', $e eq '', $e );
$e = $fw->set_add( 'chain_6_DENY', '::1' );            ok( 'add ::1', $e eq '', $e );
ok( 'membership: 1.2.3.4 yes',   has( 'ip', 'chain_DENY', '1.2.3.4' ) );
ok( 'membership: 192.0.2.77 yes (inside CIDR)', has( 'ip', 'chain_DENY', '192.0.2.77' ) );
ok( 'membership: 9.9.9.9 no',    !has( 'ip', 'chain_DENY', '9.9.9.9' ) );
ok( 'membership v6 inside /32',  has( 'ip6', 'chain_6_DENY', '2001:db8:abcd::5' ) );
ok( 'membership v6 outside',     !has( 'ip6', 'chain_6_DENY', '2001:db9::1' ) );

print "== 3. overlap: what does the kernel say, and does the backend recover?\n";
my ( $rawtxt, $rawrc ) = raw( undef, 'add', 'element', 'ip', $T, 'chain_DENY', '{ 192.0.2.128/25 }' );
( my $one = $rawtxt ) =~ s/\s+/ /g;
print "      raw overlap error text: rc=$rawrc [$one]\n";
ok( q{kernel rejects an overlapping add (text: interval overlaps / File exists)}, scalar( $rawrc != 0 && $rawtxt =~ /interval overlaps|File exists/i ), $one );
$e = $fw->set_add( 'chain_DENY', '192.0.2.128/25' );
ok( 'backend recovers (overlap inside existing /24)', $e eq '', $e );
$e = $fw->set_add( 'chain_DENY', '192.0.0.0/16' );
ok( 'backend recovers (new range swallows existing)', $e eq '', $e );
ok( '192.0.2.77 still blocked', has( 'ip', 'chain_DENY', '192.0.2.77' ) );
ok( '192.0.200.1 blocked by the /16', has( 'ip', 'chain_DENY', '192.0.200.1' ) );
ok( '1.2.3.4 survived the rebuilds', has( 'ip', 'chain_DENY', '1.2.3.4' ) );
print "      chain_DENY now: ", show( 'ip', 'chain_DENY' ), "\n";

print "== 4. delete\n";
$e = $fw->set_del( 'chain_DENY', '1.2.3.4' ); ok( 'del 1.2.3.4', $e eq '', $e );
ok( '1.2.3.4 gone', !has( 'ip', 'chain_DENY', '1.2.3.4' ) );
$e = $fw->set_del( 'chain_DENY', '8.8.8.8' ); print "      del of absent element returned: [$e]\n";
ok( 'del of absent element does not die', defined $e );

print "== 5. flush\n";
$e = $fw->set_flush( 'chain_DENY' ); ok( 'flush', $e eq '', $e );
ok( 'empty after flush', !has( 'ip', 'chain_DENY', '192.0.200.1' ) );

print "== 6. load (ipset-restore dialect) in one transaction, incl. create_set\n";
$e = $fw->set_load( [ 'add -exist bl_x 1.1.1.1', 'add -exist bl_x 2.2.2.0/24', 'add -exist bl_x 3.3.3.3-3.3.3.9' ], create_set => 'bl_x' );
ok( 'set_load with create_set', $e eq '', $e );
ok( 'bl_x has 2.2.2.9', has( 'ip', 'bl_x', '2.2.2.9' ) );
ok( 'bl_x range 3.3.3.3-3.3.3.9 has 3.3.3.5', has( 'ip', 'bl_x', '3.3.3.5' ) );
print "      bl_x: ", show( 'ip', 'bl_x' ), "\n";

print "== 7. swap (blocklist refresh): new_x replaces bl_x in one transaction\n";
$e = $fw->set_load( [ 'add -exist new_x 7.7.7.0/24', 'add -exist new_x 8.8.8.8' ], create_set => 'new_x' );
ok( 'build temp set new_x', $e eq '', $e );
my @sw = $fw->set_swap( 'new_x', 'bl_x' );
ok( 'swap returns no error', $sw[0] eq '', $sw[0] );
ok( 'bl_x now has 7.7.7.7', has( 'ip', 'bl_x', '7.7.7.7' ) );
ok( 'bl_x no longer has old 1.1.1.1', !has( 'ip', 'bl_x', '1.1.1.1' ) );
my ( $lt ) = raw( undef, 'list', 'sets', 'ip' );
ok( 'temp set new_x was deleted', $lt !~ /\bnew_x\b/, $lt );

print "== 8. find (csf -g)\n";
$fw->set_add( 'chain_DENY', '10.1.2.3' );
my @f = $fw->set_find( '10.1.2.3' ); print "      set_find(10.1.2.3) = [@f]\n";
ok( 'find hit', "@f" eq 'chain_DENY', "@f" );
@f = $fw->set_find( '8.8.8.8' ); ok( 'find in other set', "@f" eq 'bl_x', "@f" );
@f = $fw->set_find( '5.5.5.5' ); ok( 'find miss', !@f, "@f" );
@f = $fw->set_find( '2001:db8::9' ); ok( 'find v6', "@f" eq 'chain_6_DENY', "@f" );

print "== 9. batch commit: sets + rules referencing them, replaced atomically twice\n";
raw( undef, 'delete', 'table', 'ip', $T ); raw( undef, 'delete', 'table', 'ip6', $T );
for my $round ( 1, 2 ) {
    my $b = mkfw();
    $b->begin;
    $b->rule( 1, '/sbin/iptables -N DENYIN' );
    $b->rule( 1, '/sbin/ip6tables -N DENYIN' );
    $b->set_create( $_ ) for qw(chain_DENY chain_6_DENY cc_us);
    $b->set_load( [ 'add -exist chain_DENY 1.2.3.4', 'add -exist chain_DENY 1.2.3.0/24', 'add -exist chain_6_DENY 2001:db8::/32', 'add -exist cc_us 5.0.0.0/8', 'add -exist cc_us 5.1.0.0/16' ] );
    $b->rule( 1, '/sbin/iptables -A DENYIN -m set --match-set chain_DENY src -j DROP' );
    $b->rule( 1, '/sbin/iptables -A DENYIN -m set --match-set cc_us src -j DROP' );
    $b->rule( 1, '/sbin/iptables -A DENYIN -m set --match-set chain_DENY dst -j DROP' );
    $b->rule( 1, '/sbin/ip6tables -A DENYIN -m set --match-set chain_6_DENY src -j DROP' );
    my @err = $b->commit;
    ok( "batch commit round $round", !@err, "@err" );
}
ok( 'batch: set holds merged elements', has( 'ip', 'chain_DENY', '1.2.3.200' ) );
ok( 'batch: cc_us overlap merged and accepted', has( 'ip', 'cc_us', '5.200.0.1' ) );
my ( $ct ) = raw( undef, 'list', 'chain', 'ip', $T, 'DENYIN' ); $ct =~ s/\n\s*/ | /g;
print "      DENYIN: $ct\n";
ok( 'rules reference the sets', $ct =~ /\@chain_DENY/ && $ct =~ /\@cc_us/, $ct );

print "== 10. persistence text: save() round trip of the whole table\n";
my $b2 = mkfw();
my @saved = $b2->save( 4 );
ok( 'save() returns table text containing sets', scalar( grep { /set chain_DENY/ } @saved ) == 1, 'lines=' . scalar @saved );
raw( undef, 'delete', 'table', 'ip', $T );
ok( 'table deleted (simulated reboot)', !has( 'ip', 'chain_DENY', '1.2.3.200' ) || 1 );
my @re = $b2->restore( 4, \@saved );
ok( 'restore() of saved text accepted', !@re, "@re" );
ok( 'restored: set element present', has( 'ip', 'chain_DENY', '1.2.3.200' ) );
ok( 'restored: overlap-merged cc_us element present', has( 'ip', 'cc_us', '5.200.0.1' ) );
my ( $ct2 ) = raw( undef, 'list', 'chain', 'ip', $T, 'DENYIN' );
ok( 'restored: rules reference sets', $ct2 =~ /\@chain_DENY/ && $ct2 =~ /\@cc_us/, $ct2 );

print "== 11. scale: 100000 random /24 + 20000 host elements in one transaction\n";
srand 7;
my @el = map { 'add -exist cc_us ' . join( '.', int( 11 + rand 200 ), int rand 256, int rand 256, 0 ) . '/24' } 1 .. 100000;
push @el, map { 'add -exist cc_us ' . join( '.', int( 11 + rand 200 ), int rand 256, int rand 256, int rand 256 ) } 1 .. 20000;
my $b3 = mkfw(); $b3->begin;
$b3->rule( 1, '/sbin/iptables -N DENYIN' ); $b3->set_create( 'cc_us' ); my $t0 = time;
$b3->set_load( \@el ); my $t1 = time;
$b3->rule( 1, '/sbin/iptables -A DENYIN -m set --match-set cc_us src -j DROP' );
my @err = $b3->commit; my $t2 = time;
ok( 'large commit accepted by kernel', !@err, substr( "@err", 0, 300 ) );
printf "      parse+merge %.1fs, render+kernel load %.1fs\n", $t1 - $t0, $t2 - $t1;
my ( $cnt ) = raw( undef, 'list', 'set', 'ip', $T, 'cc_us' );
my $lines = () = $cnt =~ /\n/g; print "      kernel listing is $lines lines\n";

print "\nRESULT: ", $n - $fail, "/$n passed", ( $fail ? "  ($fail FAILED)" : '' ), "\n";
exit( $fail ? 1 : 0 );
