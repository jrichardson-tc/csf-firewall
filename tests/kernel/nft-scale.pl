#!/usr/bin/perl
# Capacity and correctness of the nft sets with blocklist-sized input, on a test box, as root.
#
#   CSF_LIB=/path/to/lib perl nft-scale.pl            # 200,000 IPv4 elements (default)
#   CSF_SCALE=1000000 CSF_LIB=... perl nft-scale.pl   # a million
#
# Builds ONE scratch table (csftest_sc, no hooks, so it cannot touch traffic) and drives the real backend through the
# same operations csf does with a country or block list: one atomic load, spot lookups, single adds and deletes while
# the set is large, save() and restore() (what `csf -r` and a reboot do). Nothing is compared against the kernel's own
# idea of the set: a reference list of merged ranges is built in this script and every sample (members, the address
# just below and just above each sampled range) is checked against it.
#
# Reported: time of each phase, peak memory of the `nft` process that loads the set, memory the kernel holds for it.
# Fails on: any wrong membership answer, a load the kernel refuses, or batching that does not amortise.
# Reported, not judged: what a single add, delete or lookup costs. It depends on the total number of elements in the table,
# not on the set that is changed (section 0): nft 1.1.5 reads every set of the table for every single-element command.
use strict; use warnings;
BEGIN { unshift @INC, $ENV{CSF_LIB} || "/usr/local/csf/lib" }
use ConfigServer::Firewall;
use IPC::Open3; use Symbol 'gensym'; use File::Temp qw(tempfile);
use Time::HiRes qw(time);

my $N    = $ENV{CSF_SCALE} || 200_000;
my $NFT  = '/usr/sbin/nft';
my $T    = 'csftest_sc';
my ( $fail, $n ) = ( 0, 0 );
my $TMP    = $ENV{CSF_TMP} || $ENV{HOME} || "/root";             # must allow exec (/tmp is noexec on some hosts)
my $RSSLOG = "$TMP/csftest_sc.rss.$$";

# `nft` wrapped so the peak memory of the child is recorded (no /usr/bin/time on the target)
my $WRAP = "$TMP/csftest_sc.nft.$$";
{
    open my $w, '>', $WRAP or die "wrapper: $!";
    print $w <<"PY";
#!/usr/bin/python3
import os, resource, subprocess, sys
p = subprocess.run([ "$NFT" ] + sys.argv[1:])
kb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
with open("$RSSLOG", "a") as f: f.write("%d\\n" % kb)
sys.exit(p.returncode)
PY
    close $w; chmod 0755, $WRAP;
}
sub peak_rss_mb { open my $f, '<', $RSSLOG or return 0; my $m = 0; while ( <$f> ) { chomp; $m = $_ if $_ > $m } close $f; return $m / 1024 }
sub meminfo { open my $f, '<', '/proc/meminfo' or return {}; my %m; while ( <$f> ) { $m{$1} = $2 if /^(\w+):\s+(\d+)/ } return \%m }

sub raw { my ( @a ) = @_; my $err = gensym; my $pid = open3( my $w, my $r, $err, $NFT, @a ); close $w;
          my $o = do { local $/; <$r> } // ''; my $e = do { local $/; <$err> } // ''; waitpid $pid, 0; return ( $o . $e, $? >> 8 ) }

sub runner
{
    my ( $argv, $stdin ) = @_;
    my @a = @{ $argv };
    die "refusing non-nft binary [$a[0]]" unless $a[0] eq $WRAP;
    $a[0] = $WRAP;
    for ( @a[ 1 .. $#a ] ) { s/^csf$/$T/ }
    my $scr;
    if ( defined $stdin )
    {
        $scr = $stdin;
        $scr =~ s/\b(table|ip|ip6|inet) csf\b/$1 $T/g;
        $scr =~ s{type \w+ hook \w+ priority [^;]+;\s*(?:policy \w+;)?}{}g;     # base chains inert
        die "SAFETY: hook in script" if $scr =~ /\bhook\b/;
        die "SAFETY: foreign table in script" if grep { $_ ne $T } $scr =~ /\b(?:table|set|chain|element)\s+(?:ip6?|inet)\s+(\S+)/g;
    }
    die "SAFETY: ruleset in argv" if grep { /^ruleset$/ } @a;
    my ( $fh, $file );
    if ( defined $scr ) { ( $fh, $file ) = tempfile( UNLINK => 1 ); print $fh $scr; close $fh; for ( @a ) { $_ = $file if $_ eq '-' } }
    my $err = gensym; my $pid = open3( my $w, my $r, $err, @a ); close $w;
    my @o = <$r>; my @e = <$err>; waitpid $pid, 0; chomp for @o, @e;
    return ( [ @o, @e ], $? >> 8 );
}
sub mkfw { ConfigServer::Firewall->new( { FIREWALL_BACKEND => 'nft', NFT => $WRAP, IPTABLES => '/sbin/iptables', IP6TABLES => '/sbin/ip6tables', IPV6 => 1 }, runner => \&runner ) }
sub ok($$;$) { my ( $name, $cond, $detail ) = @_; $n++; if ( $cond ) { print "PASS  $name\n" } else { $fail++; print "FAIL  $name\n"; print "      $detail\n" if defined $detail } }

END { raw( 'delete', 'table', 'ip', $T ); raw( 'delete', 'table', 'ip6', $T ); unlink $WRAP, $RSSLOG; my ( $t ) = raw( 'list', 'tables' ); print "CLEANUP: $T tables left: ", ( $t =~ /\Q$T\E/ ? "YES" : "none" ), "\n" }
$SIG{INT} = $SIG{TERM} = sub { exit 2 };
{ my ( $t ) = raw( 'list', 'tables' ); die "table $T already exists" if $t =~ /\Q$T\E/ }

sub ip2s { join '.', ( $_[0] >> 24 ) & 255, ( $_[0] >> 16 ) & 255, ( $_[0] >> 8 ) & 255, $_[0] & 255 }
sub present { my ( $fam, $set, $ip ) = @_; my ( undef, $rc ) = raw( 'get', 'element', $fam, $T, $set, "{ $ip }" ); return $rc == 0 }

# ---------------------------------------------------------------------------------------------------------------
print "== 0. what ONE change costs as the table grows (nft reads every set of the table for every single-element command)\n";
{
    my $fw0 = mkfw(); $fw0->begin; $fw0->rule( 1, '/sbin/iptables -N DENYIN' ); $fw0->set_create( 'chain_DENY' ); $fw0->set_create( 'bl_grow' );
    $fw0->rule( 1, '/sbin/iptables -A DENYIN -m set --match-set chain_DENY src -j DROP' ); $fw0->rule( 1, '/sbin/iptables -A DENYIN -m set --match-set bl_grow src -j DROP' );
    my @e00 = $fw0->commit; die "cannot create the test table: @e00" if @e00;
    my ( $have, $worst_batch_ratio ) = ( 0, 0 );
    printf "      %9s  %10s  %10s  %10s  %22s\n", 'ranges', 'add', 'delete', 'lookup', '100 adds, one command';
    for my $target ( 1_000, 10_000, 50_000, 150_000 )
    {
        my @l = map { 'add -exist bl_grow ' . ip2s( ( 11 << 24 ) + $_ * 512 ) . '/24' } $have .. $target - 1;   # every other /24: no merging
        my $e = $fw0->set_load( \@l ); $have = $target;
        ok( "$target ranges loaded into the table", $e eq '', substr( $e, 0, 200 ) );
        my ( $txt ) = raw( 'list', 'set', 'ip', $T, 'bl_grow' ); my $nranges = () = $txt =~ /\d+\.\d+\.\d+\.\d+-\d+\.\d+\.\d+\.\d+|\d+\.\d+\.\d+\.\d+\/\d+/g;
        my $gap = ip2s( ( 11 << 24 ) + int( $target / 2 ) * 512 + 256 + 5 );
        ok( "  the table holds $target separate ranges (first and last present, a gap between two ranges absent)", $nranges >= $target && present( 'ip', 'bl_grow', ip2s( 11 << 24 ) ) && present( 'ip', 'bl_grow', ip2s( ( 11 << 24 ) + ( $target - 1 ) * 512 + 77 ) ) && !present( 'ip', 'bl_grow', $gap ), "$nranges listed" );
        my ( @a, @d, @g );
        for my $i ( 1 .. 3 )
        {
            my $t = time; $fw0->set_add( 'chain_DENY', "203.0.113.$i" ); push @a, time - $t;
            $t = time; present( 'ip', 'chain_DENY', "203.0.113.$i" ); push @g, time - $t;
            $t = time; $fw0->set_del( 'chain_DENY', "203.0.113.$i" ); push @d, time - $t;
        }
        my $avg = sub { my $x = 0; $x += $_ for @_; $x / @_ };
        my $tb = time; my $eb = $fw0->set_load( [ map { "add -exist chain_DENY 198.51.100.$_" } 1 .. 100 ] ); $tb = time - $tb; my @eb = $eb eq '' ? () : ( $eb );
        printf "      %9d  %8.0f ms  %8.0f ms  %8.0f ms  %20.0f ms\n", $target, 1000 * $avg->( @a ), 1000 * $avg->( @d ), 1000 * $avg->( @g ), 1000 * $tb;
        ok( "  100 adds in one command are accepted and cost about one add", !@eb && $tb < 3 * $avg->( @a ) + 0.05, sprintf '%.0f ms vs %.0f ms', 1000 * $tb, 1000 * $avg->( @a ) );
        $fw0->set_flush( 'chain_DENY' );
    }
    raw( 'delete', 'table', 'ip', $T ); raw( 'delete', 'table', 'ip6', $T );
}

# ---------------------------------------------------------------------------------------------------------------
print "== 1. build $N IPv4 elements (80% /24, 15% hosts, 4% /16../20, 1% /12) and an independent reference\n";
srand 20260211;
my ( @lines, @iv );          # @iv: [ start, end ]
my $add = sub { my ( $start, $len ) = @_; my $mask = $len == 0 ? 0 : ( 0xFFFFFFFF << ( 32 - $len ) ) & 0xFFFFFFFF; my $s = $start & $mask; my $e = $s | ( ~$mask & 0xFFFFFFFF );
                push @iv, [ $s, $e ]; push @lines, 'add -exist cc_us ' . ip2s( $s ) . ( $len == 32 ? '' : "/$len" ) };
my $rnd = sub { ( 11 << 24 ) + int( rand( 200 * 2**24 ) ) };              # 11.0.0.0 .. 210.255.255.255
my @mix = split /,/, ( $ENV{CSF_MIX} // '80,15,4,1' );        # percent of /24, hosts, /16../20, /12
for ( 1 .. int( $N * $mix[0] / 100 ) ) { $add->( $rnd->(), 24 ) }
for ( 1 .. int( $N * $mix[1] / 100 ) ) { $add->( $rnd->(), 32 ) }
for ( 1 .. int( $N * $mix[2] / 100 ) ) { $add->( $rnd->(), 16 + int rand 5 ) }
for ( 1 .. int( $N * $mix[3] / 100 ) ) { $add->( $rnd->(), 12 ) }
my @merged;
for my $r ( sort { $a->[0] <=> $b->[0] } @iv )
{
    if ( @merged and $r->[0] <= $merged[-1][1] + 1 ) { $merged[-1][1] = $r->[1] if $r->[1] > $merged[-1][1] }
    else { push @merged, [ @{ $r } ] }
}
printf "      %d input lines -> %d disjoint ranges in the reference\n", scalar @lines, scalar @merged;

# IPv6: /48s at distinct random positions in 2000::/3
my ( @l6, %have6 );
my $N6 = int( $N / 4 );
while ( @l6 < $N6 ) { my @g = ( 0x2000 + int( rand 0x2000 ), int( rand 65536 ), int( rand 65536 ) ); my $k = sprintf '%x:%x:%x', @g; next if $have6{$k}++; push @l6, 'add -exist cc_6_us ' . $k . '::/48' }

# ---------------------------------------------------------------------------------------------------------------
print "== 2. one atomic load (what a restart does)\n";
my $m0 = meminfo(); my $fw = mkfw();
my $t0 = time;
$fw->begin; $fw->rule( 1, '/sbin/iptables -N DENYIN' ); $fw->rule( 1, '/sbin/ip6tables -N DENYIN' );
$fw->set_create( 'cc_us' ); $fw->set_create( 'cc_6_us' );
$fw->set_load( \@lines ); my $t1 = time; $fw->set_load( \@l6 ); my $t2 = time;
$fw->rule( 1, '/sbin/iptables -A DENYIN -m set --match-set cc_us src -j DROP' );
$fw->rule( 1, '/sbin/ip6tables -A DENYIN -m set --match-set cc_6_us src -j DROP' );
my @err = $fw->commit; my $t3 = time;
my $m1 = meminfo();
ok( 'the kernel accepts the transaction', !@err, substr( "@err", 0, 300 ) );
printf "      parse+merge v4 %.1fs, v6 %.1fs, render+kernel load %.1fs (total %.1fs)\n", $t1 - $t0, $t2 - $t1, $t3 - $t2, $t3 - $t0;
printf "      peak memory of the nft process: %.0f MB; perl process: %.0f MB\n", peak_rss_mb(), do { open my $s, '<', '/proc/self/status'; my $h = 0; while ( <$s> ) { $h = $1 / 1024 if /^VmHWM:\s+(\d+)/ } $h };
printf "      kernel memory: MemAvailable -%.0f MB, Slab +%.0f MB\n", ( $m0->{MemAvailable} - $m1->{MemAvailable} ) / 1024, ( $m1->{Slab} - $m0->{Slab} ) / 1024;
ok( 'the whole load took under 5 minutes', $t3 - $t0 < 300, sprintf( '%.0fs', $t3 - $t0 ) );

# ---------------------------------------------------------------------------------------------------------------
print "== 3. membership against the reference (members, and the address just below / above a range)\n";
my $SAMPLES = $ENV{CSF_SAMPLES} || 25;
my ( $bad, $checked, $ts ) = ( 0, 0, time );
for ( 1 .. $SAMPLES )
{
    my $r = $merged[ int rand @merged ];
    my @cases = ( [ $r->[0], 1 ], [ $r->[1], 1 ], [ $r->[0] + int( ( $r->[1] - $r->[0] ) / 2 ), 1 ] );
    push @cases, [ $r->[0] - 1, 0 ] if $r->[0] > 0;
    push @cases, [ $r->[1] + 1, 0 ] if $r->[1] < 0xFFFFFFFF;
    for my $c ( @cases ) { my $got = present( 'ip', 'cc_us', ip2s( $c->[0] ) ) ? 1 : 0; $checked++; if ( $got != $c->[1] ) { $bad++; print "      WRONG: ", ip2s( $c->[0] ), " expected ", ( $c->[1] ? "member" : "not member" ), "\n" if $bad < 6 } }
}
ok( "$checked boundary and interior lookups all agree with the reference", $bad == 0, "$bad wrong" );
printf "      %.2f s per lookup (a `nft get element` process each)\n", ( time - $ts ) / $checked;
my ( $bad6, $c6 ) = ( 0, 0 );
for ( 1 .. int( $SAMPLES / 2 ) )
{
    my $k = ( keys %have6 )[ int rand scalar keys %have6 ];
    my ( $in, $out ) = ( "$k:1::1", undef );
    my @g = split /:/, $k; $g[2] = sprintf '%x', hex( $g[2] ) ^ 1; my $k2 = join ':', @g;
    $c6++; $bad6++ unless present( 'ip6', 'cc_6_us', "$k:ab::1" );
    unless ( $have6{$k2} ) { $c6++; $bad6++ if present( 'ip6', 'cc_6_us', "$k2:ab::1" ) }
}
ok( "$c6 IPv6 lookups (inside a /48, and a neighbouring /48 that is not listed)", $bad6 == 0, "$bad6 wrong" );

# ---------------------------------------------------------------------------------------------------------------
print "== 4. single changes while the set is large (what lfd does for every ban)\n";
{
    my @t; my $e;
    for my $i ( 1 .. 20 ) { my $s = time; $e = $fw->set_add( 'cc_us', "203.0.113.$i" ); push @t, time - $s; last if $e }
    ok( '20 single adds accepted', !$e, $e );
    my ( $sum, $max ) = ( 0, 0 ); for ( @t ) { $sum += $_; $max = $_ if $_ > $max }
    printf "      add: %.3f s average, %.3f s worst\n", $sum / @t, $max;
    ok( 'an added address is a member', present( 'ip', 'cc_us', '203.0.113.7' ) );
    @t = (); for my $i ( 1 .. 20 ) { my $s = time; $e = $fw->set_del( 'cc_us', "203.0.113.$i" ); push @t, time - $s }
    ( $sum, $max ) = ( 0, 0 ); for ( @t ) { $sum += $_; $max = $_ if $_ > $max }
    printf "      delete: %.3f s average, %.3f s worst\n", $sum / @t, $max;
    ok( 'a deleted address is gone', !present( 'ip', 'cc_us', '203.0.113.7' ) || 0 );
    my $s = time; my @f = $fw->set_find( ip2s( $merged[ int( @merged / 2 ) ][0] ) ); my $dt = time - $s;
    printf "      csf -g style set_find: %.2f s, found in [@f]\n", $dt;
    ok( 'set_find locates a member in the big set', "@f" eq 'cc_us', "@f" );
}

# ---------------------------------------------------------------------------------------------------------------
print "== 5. save() and restore() (csf -r, reboot)\n";
{
    my $s = time; my @saved = $fw->save( 4 ); my $t_save = time - $s;
    my $bytes = 0; $bytes += length( $_ ) + 1 for @saved;
    printf "      save(): %.1fs, %.1f MB of text\n", $t_save, $bytes / 1048576;
    ok( 'save() returned the table with the set', scalar( grep { /set cc_us \{/ } @saved ) == 1 );
    raw( 'delete', 'table', 'ip', $T );
    $s = time; my @re = $fw->restore( 4, \@saved ); my $t_re = time - $s;
    printf "      restore(): %.1fs\n", $t_re;
    ok( 'restore() is accepted by the kernel', !@re, substr( "@re", 0, 300 ) );
    my $bad = 0;
    for ( 1 .. 40 ) { my $r = $merged[ int rand @merged ]; $bad++ unless present( 'ip', 'cc_us', ip2s( $r->[0] ) ); $bad++ if $r->[0] > 0 and present( 'ip', 'cc_us', ip2s( $r->[0] - 1 ) ) }
    ok( '80 lookups after the restore still agree with the reference', $bad == 0, "$bad wrong" );
    ok( 'save plus restore each took under 5 minutes', $t_save < 300 && $t_re < 300 );
}

print "\nRESULT: ", $n - $fail, "/$n passed", ( $fail ? "  ($fail FAILED)" : '' ), "\n";
exit( $fail ? 1 : 0 );
