#!/usr/bin/perl
# Load test of CONNLIMIT and PORTFLOOD on the nftables backend, with real traffic, on a test box, as root.
#   CSF_LIB=/path/to/lib perl nft-load.pl
# Two network namespaces joined by a veth pair:
#     csfld_cli  10.79.0.2  --  10.79.0.1  csfld_fw
# The client namespace owns all of 10.80.0.0/15 (a local route), so it can use up to 131,070 source addresses. csf's
# rules, built by the real backend from the command lines csf.pl issues for CONNLIMIT="81;3" and
# PORTFLOOD="80;tcp;20;5", are loaded into the firewall namespace as table `csf`; the servers run there. A namespace
# has its own netfilter rules and its own conntrack count, so nothing here touches the host's ruleset or fills the
# host's conntrack table; every nft call is wrapped as `ip netns exec csfld_fw nft ...`. Each section starts with
# fresh namespaces. The traffic is made by nft-load-traffic.py (next to this file): held TCP connections, real
# connects at a set rate, and raw SYN floods.
# Sections: CONNLIMIT with 15,000 sources x 3 held connections; a sustained PORTFLOOD flood (how much a flooding
# source gets through, and whether a polite source is affected); many sources under the PORTFLOOD rate; what happens
# when a per-source set is full (csf caps CONNLIMIT sets at 1,048,576 sources and PORTFLOOD sets at 65,535; here the caps are lowered to 1,000,
# the behaviour at the cap is the same).
# Needs: root, ip, nft, perl, python3. Leaves nothing behind; the host's `nft -s list ruleset` is compared before/after.
use strict; use warnings;
BEGIN { unshift @INC, $ENV{CSF_LIB} || "/usr/local/csf/lib" }
use ConfigServer::Firewall;
use IPC::Open2; use IPC::Open3; use Symbol 'gensym'; use File::Temp qw(tempfile tempdir);
use Digest::MD5 qw(md5_hex);
use FindBin;
use POSIX ();
use Time::HiRes qw(sleep time);
my $PARENT = $$;

my $NFT = '/usr/sbin/nft';
my $IP  = '/usr/sbin/ip'; $IP = '/sbin/ip' unless -x $IP;
my $PY  = 'python3';
my $HELPER = "$FindBin::Bin/nft-load-traffic.py";
my %NS = ( cli => 'csfld_cli', fw => 'csfld_fw' );
my ( $fail, $n ) = ( 0, 0 );
my @kids;
my $WORK = tempdir( 'csfld-XXXXXX', DIR => $ENV{CSF_TMP} || $ENV{HOME} || '/root', CLEANUP => 0 );
my ( $CL_PORT, $CL_LIM ) = ( 81, 3 );
my ( $PF_PORT, $PF_COUNT, $PF_SECS ) = ( 80, 20, 5 );
my $SCALE = $ENV{CSF_LOAD_SOURCES} || 15000;     # CONNLIMIT sources (x3 connections each; conntrack in a namespace is capped at nf_conntrack_max)

sub ok($$;$) { my ( $name, $cond, $detail ) = @_; $n++; if ( $cond ) { print "PASS  $name\n" } else { $fail++; print "FAIL  $name\n"; print "      $detail\n" if defined $detail } }
sub info { print "INFO  @_\n" }

sub cmd
{
    my ( @a ) = @_; my $err = gensym;
    my $pid = open3( my $w, my $r, $err, @a ); close $w;
    my $o = do { local $/; <$r> } // ''; my $e = do { local $/; <$err> } // ''; waitpid $pid, 0;
    return ( $o . $e, $? >> 8 );
}
sub inns { my ( $ns, @a ) = @_; return cmd( $IP, 'netns', 'exec', $NS{$ns}, @a ) }

# the backend's tool runner: nft, inside the firewall namespace only; %REWRITE changes the loaded text (test-only)
my %REWRITE;
sub runner
{
    my ( $argv, $stdin ) = @_;
    my @a = @{ $argv };
    die "refusing non-nft binary" unless $a[0] eq $NFT;
    die "SAFETY: ruleset in argv" if grep { /^ruleset$/ } @a;
    my ( $fh, $file );
    if ( defined $stdin )
    {
        $stdin =~ s/\bsize (?:65535|1048576)\b/size $REWRITE{size}/g if $REWRITE{size};
        $stdin =~ s/\bupdate \@rhits_/add \@rhits_/g                if $REWRITE{add};     # the rate set as it was before the fix
        ( $fh, $file ) = tempfile( UNLINK => 1, DIR => $WORK ); print $fh $stdin; close $fh; for ( @a ) { $_ = $file if $_ eq '-' }
    }
    my ( $out, $rc ) = cmd( $IP, 'netns', 'exec', $NS{fw}, @a );
    return ( [ split /\n/, $out ], $rc );
}

# the command lines csf.pl issues for CONNLIMIT="81;3" and PORTFLOOD="80;tcp;20;5" (ETH_DEVICE unset: ! -i lo), plus
# the ESTABLISHED accept, the port accepts and the INPUT policy
sub load_rules
{
    my $fw = ConfigServer::Firewall->new( { FIREWALL_BACKEND => 'nft', NFT => $NFT, IPTABLES => '/sbin/iptables', IP6TABLES => '/sbin/ip6tables', IPV6 => 0 }, runner => \&runner );
    my $i = '/sbin/iptables';
    my @c = (
        "$i -N PORTFLOOD", "$i -N CONNLIMIT",
        "$i -A INPUT -i lo -j ACCEPT",
        "$i -A INPUT ! -i lo -p tcp --dport $PF_PORT -m conntrack --ctstate NEW -m recent --set --name $PF_PORT",
        "$i -A INPUT ! -i lo -p tcp --dport $PF_PORT -m conntrack --ctstate NEW -m recent --update --seconds $PF_SECS --hitcount $PF_COUNT --name $PF_PORT -j PORTFLOOD",
        "$i -A INPUT ! -i lo -p tcp --syn --dport $CL_PORT -m connlimit --connlimit-above $CL_LIM -j CONNLIMIT",
        "$i -A PORTFLOOD -j DROP",
        "$i -A CONNLIMIT -p tcp -j REJECT --reject-with tcp-reset",
        "$i -A INPUT ! -i lo -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "$i -A INPUT ! -i lo -p tcp --dport $PF_PORT -m conntrack --ctstate NEW -j ACCEPT",
        "$i -A INPUT ! -i lo -p tcp --dport $CL_PORT -m conntrack --ctstate NEW -j ACCEPT",
        "$i --policy INPUT DROP",
    );
    $fw->begin;
    foreach my $c ( @c ) { my @e = $fw->rule( 1, $c ); die "rule [$c]: @e" if @e }
    my @err = $fw->commit;
    die "commit: @err" if @err;
}

sub spawn
{
    my ( $ns, $tag, @a ) = @_;
    my $pid = fork; die "fork: $!" unless defined $pid;
    if ( !$pid )
    {
        POSIX::setsid();
        open STDIN, '<', '/dev/null'; open STDOUT, '>', "$WORK/$tag.out"; open STDERR, '>&', \*STDOUT;
        exec( $IP, 'netns', 'exec', $NS{$ns}, @a ) or POSIX::_exit( 127 );
    }
    push @kids, $pid; return $pid;
}
sub stop
{
    for my $p ( @_ )
    {
        kill 'TERM', -$p; kill 'TERM', $p;
        my $t = time; 1 while !waitpid( $p, POSIX::WNOHANG() ) and time - $t < 5 and !sleep 0.05;
        if ( kill( 0, $p ) ) { kill 'KILL', -$p; kill 'KILL', $p; waitpid $p, 0 }
        @kids = grep { $_ != $p } @kids;
    }
}
sub slurp { my ( $f ) = @_; open my $h, '<', $f or return ''; local $/; my $s = <$h>; return $s // '' }

sub ns_down { for my $ns ( values %NS ) { my ( $p ) = cmd( $IP, 'netns', 'pids', $ns ); kill 'KILL', $p =~ /(\d+)/g if $p =~ /\d/; cmd( $IP, 'netns', 'del', $ns ) } }
sub topo
{
    ns_down();
    cmd( $IP, 'netns', 'add', $_ ) for values %NS;
    cmd( $IP, 'link', 'add', 'csfld_c', 'netns', $NS{cli}, 'type', 'veth', 'peer', 'name', 'csfld_f', 'netns', $NS{fw} );
    inns( 'cli', $IP, 'link', 'set', 'lo', 'up' ); inns( 'fw', $IP, 'link', 'set', 'lo', 'up' );
    inns( 'cli', $IP, 'addr', 'add', '10.79.0.2/24', 'dev', 'csfld_c' ); inns( 'cli', $IP, 'link', 'set', 'csfld_c', 'up' );
    inns( 'fw',  $IP, 'addr', 'add', '10.79.0.1/24', 'dev', 'csfld_f' ); inns( 'fw',  $IP, 'link', 'set', 'csfld_f', 'up' );
    inns( 'cli', $IP, 'route', 'add', 'local', '10.80.0.0/15', 'dev', 'lo' );                 # the client owns the whole /15
    inns( 'fw',  $IP, 'route', 'add', '10.80.0.0/15', 'via', '10.79.0.2' );
    inns( 'fw', 'sysctl', '-q', '-w', $_ ) for 'net.core.somaxconn=65535', 'net.ipv4.tcp_max_syn_backlog=65535';
    inns( 'cli', 'sysctl', '-q', '-w', $_ ) for 'net.ipv4.ip_local_port_range=1024 65000', 'net.ipv4.neigh.default.gc_thresh3=8192';
}

sub accepted     # packets of the INPUT rule that accepts new connections to a port (csf's port accept, no set involved)
{
    my ( $port ) = @_;
    my ( $o ) = inns( 'fw', $NFT, 'list', 'chain', 'ip', 'csf', 'INPUT' );
    for ( split /\n/, $o ) { next if /\@/; return $1 if /tcp dport $port\b/ and /ct state new/ and /accept/ and /counter packets (\d+)/ }
    die "no accept rule for port $port in:\n$o";
}
sub chain_counter { my ( $chain, $re ) = @_; my ( $o ) = inns( 'fw', $NFT, 'list', 'chain', 'ip', 'csf', $chain ); for ( split /\n/, $o ) { return $1 if /$re/ and /counter packets (\d+)/ } return -1 }
sub set_count    { my ( $prefix ) = @_; my ( $l ) = inns( 'fw', $NFT, 'list', 'sets', 'ip' ); my ( $name ) = $l =~ /set ($prefix\w*) \{/ or return -1; my ( $o ) = inns( 'fw', $NFT, 'list', 'set', 'ip', 'csf', $name ); my $c = () = $o =~ /10\.80\.\d+\.\d+/g; return $c }
sub ct_count     { my ( $ns ) = @_; my ( $o ) = $ns ? inns( $ns, 'cat', '/proc/sys/net/netfilter/nf_conntrack_count' ) : cmd( 'cat', '/proc/sys/net/netfilter/nf_conntrack_count' ); chomp $o; return $o }

my ( $cpid, $CIN, $COUT );
sub client_start { $cpid = open2( $COUT, $CIN, $IP, 'netns', 'exec', $NS{cli}, $PY, $HELPER, 'client' ); push @kids, $cpid }
sub client { my ( $line ) = @_; print $CIN "$line\n"; $CIN->flush; my $r = <$COUT>; chomp( $r //= 'no answer' ); return $r }
sub client_stop { return unless $cpid; print $CIN "quit\n" if $CIN; close $CIN; waitpid $cpid, 0; @kids = grep { $_ != $cpid } @kids; $cpid = undef }
sub parse { my ( $r ) = @_; my %h = $r =~ /(\w+) ([\d.]+)/g; return \%h }
sub server_status { my ( $tag ) = @_; my $s = slurp( "$WORK/$tag.status" ); my %h = $s =~ /(\w+) (\d+)/g; return \%h }

sub cleanup { stop( @kids ) if @kids; ns_down() }
my ( $before ) = cmd( $NFT, '-s', 'list', 'ruleset' );
END
{
    if ( $$ == $PARENT )
    {
        my $rc = $?; cleanup();
        my ( $after ) = cmd( $NFT, '-s', 'list', 'ruleset' );
        my ( $l ) = cmd( $IP, 'netns', 'list' );
        print "CLEANUP: namespaces left: ", ( $l =~ /csfld_/ ? "YES" : "none" ), "; host ruleset ", ( md5_hex( $after ) eq md5_hex( $before ) ? "unchanged" : "CHANGED" ), "\n";
        cmd( 'rm', '-rf', $WORK );
        $? = $rc;
    }
}
$SIG{INT} = $SIG{TERM} = sub { exit 2 };
die "no $HELPER\n" unless -r $HELPER;
{ my ( $l ) = cmd( $IP, 'netns', 'list' ); die "namespaces csfld_* already exist\n" if $l =~ /csfld_/ }
my ( $mem0 ) = cmd( 'free', '-m' ); my ( $avail0 ) = $mem0 =~ /^Mem:(?:\s+\d+){5}\s+(\d+)/m;
info( "host: nf_conntrack_max " . slurp( '/proc/sys/net/netfilter/nf_conntrack_max' ) =~ s/\s//gr . ", conntrack entries " . ct_count() . ", memory available ${avail0} MB" );

# ---------------------------------------------------------------------------------------------------------------
my %ONLY = map { $_ => 1 } split /,/, ( $ENV{CSF_LOAD_ONLY} || 'connlimit,portflood,full' );
my ( $r, $t );
if ( $ONLY{connlimit} ) {
print "== CONNLIMIT: $SCALE sources x $CL_LIM held connections each (limit $CL_LIM on port $CL_PORT)\n";
topo(); load_rules();
spawn( 'fw', 'srv81', $PY, $HELPER, 'server', '10.79.0.1', $CL_PORT, "$WORK/srv81.status" );
sleep 0.5; client_start();
my $hct0 = ct_count();
$r = parse( client( "open 10.79.0.1 $CL_PORT 1 $SCALE $CL_LIM 10" ) );
my $want = $SCALE * $CL_LIM;
ok( "all $want connections are admitted (ok $r->{ok}, refused $r->{refused}, timeout $r->{timeout}, other $r->{other})", $r->{ok} == $want );
info( sprintf "opened in %.1f s (%.0f connections/s)", $r->{secs}, $r->{ok} / ( $r->{secs} || 1 ) );
$t = time; sleep 0.5 while ( server_status( 'srv81' )->{open} // 0 ) < $want and time - $t < 20;
ok( "the server holds all of them", ( server_status( 'srv81' )->{open} // 0 ) == $want, "open " . ( server_status( 'srv81' )->{open} // '?' ) );
my $el = set_count( 'connlimit_' );
ok( "the connlimit set has one element per source ($el)", $el == $SCALE );
{ my ( $l ) = inns( 'fw', $NFT, 'list', 'sets', 'ip' ); my ( $sz ) = $l =~ /set connlimit_\w+ \{[^}]*?size (\d+)/s; my $ctmax = slurp( '/proc/sys/net/netfilter/nf_conntrack_max' ) + 0;
  ok( "the connlimit set's cap (" . ( $sz // '?' ) . ") is above nf_conntrack_max ($ctmax), so conntrack fills before the set can", ( $sz // 0 ) > $ctmax ) }
info( "firewall namespace conntrack entries: " . ct_count( 'fw' ) . "; host: " . ct_count() . " (before: $hct0)" );
ok( "the host's conntrack table is not filled by the namespace (host entries stay under 5,000)", ct_count() < 5000, "host entries " . ct_count() );
$r = parse( client( "open 10.79.0.1 $CL_PORT 1 $SCALE 1 10" ) );
ok( "every source's next connection is refused with a reset ($r->{refused} of $SCALE; ok $r->{ok}, timeout $r->{timeout})", $r->{refused} == $SCALE && $r->{ok} == 0 );
info( sprintf "%d refusals in %.1f s", $r->{refused}, $r->{secs} );
$r = parse( client( "open 10.79.0.1 $CL_PORT 50000 1 5 5" ) );
ok( "a new source, with $SCALE sources tracked: $CL_LIM admitted, 2 refused (ok $r->{ok}, refused $r->{refused})", $r->{ok} == $CL_LIM && $r->{refused} == 2 );
my ( $mem1 ) = cmd( 'free', '-m' ); my ( $avail1 ) = $mem1 =~ /^Mem:(?:\s+\d+){5}\s+(\d+)/m;
info( "memory available with all connections held: ${avail1} MB (before ${avail0} MB)" );
my $closed = client( 'closeall' );
$t = time; sleep 0.5 while ( server_status( 'srv81' )->{open} // 1 ) > 0 and time - $t < 30;
ok( "after the clients close, the server has no connection left ($closed)", ( server_status( 'srv81' )->{open} // 1 ) == 0 );
$r = parse( client( "open 10.79.0.1 $CL_PORT 1 1 5 5" ) );
ok( "the slots are free again: a source that was at its limit gets $CL_LIM again (ok $r->{ok}, refused $r->{refused})", $r->{ok} == $CL_LIM && $r->{refused} == 2 );
client( 'closeall' );
$t = time; my $left; do { sleep 1; $left = set_count( 'connlimit_' ) } while $left > 5 and time - $t < 60;
info( sprintf "connlimit set elements %.0f s after the connections closed: %d (of %d)", time - $t, $left, $SCALE + 2 );
ok( "the kernel cleans the set up once the connections are gone (under 1% left after at most 60 s)", $left >= 0 && $left < ( $SCALE / 100 ) );
client_stop(); stop( @kids );
}

# ---------------------------------------------------------------------------------------------------------------
my $RATE = $PF_COUNT / $PF_SECS;          # the token bucket refill, per second
my $BURST = $PF_COUNT;                     # packets admitted before the first refusal (burst 19 + the first packet)
sub flood_run
{
    my ( $label, $nsrc, $pps, $secs ) = @_;
    my $acc0 = accepted( $PF_PORT );
    my $drop0 = chain_counter( 'PORTFLOOD', qr/drop/ );
    spawn( 'fw', 'srv80', $PY, $HELPER, 'server', '10.79.0.1', $PF_PORT, "$WORK/srv80.status" );
    sleep 0.3;
    my $polite = spawn( 'cli', 'polite', $PY, $HELPER, 'connect_rate', '10.81.255.1', '10.79.0.1', $PF_PORT, 1, $secs );
    my $fl = spawn( 'cli', 'flood', $PY, $HELPER, 'flood', '10.79.0.1', $PF_PORT, 1, $nsrc, $pps, $secs );
    sleep 1.5;
    my $mid_el = set_count( 'rhits_' );
    waitpid $fl, 0; waitpid $polite, 0; @kids = grep { $_ != $fl && $_ != $polite } @kids;
    my $sent = parse( slurp( "$WORK/flood.out" ) );
    my $pol  = parse( slurp( "$WORK/polite.out" ) );
    my $acc  = accepted( $PF_PORT ) - $acc0;
    my $drop = chain_counter( 'PORTFLOOD', qr/drop/ ) - $drop0;
    return { sent => $sent->{sent} // 0, secs => $sent->{secs} // $secs, acc => $acc - ( $pol->{ok} // 0 ), drop => $drop, polite_ok => $pol->{ok} // 0, polite_fail => $pol->{fail} // 0, set => $mid_el };
}

if ( $ONLY{portflood} ) {
print "== PORTFLOOD: sustained flood above the rate (PORTFLOOD=\"$PF_PORT;tcp;$PF_COUNT;$PF_SECS\": $RATE/s, burst $BURST)\n";
topo(); load_rules();
my ( $NF, $PPS, $SECS ) = ( 1000, 10000, 30 );      # 10 SYNs/s per source, 2.5 x the rate, for 30 s
my $f = flood_run( 'add', $NF, $PPS, $SECS );
my $per = $f->{acc} / $NF; my $per_s = $per / $f->{secs};
info( sprintf "flood: %d SYNs from %d sources in %.1f s (%.0f/s); admitted %d, dropped by PORTFLOOD %d", $f->{sent}, $NF, $f->{secs}, $f->{sent} / ( $f->{secs} || 1 ), $f->{acc}, $f->{drop} );
info( sprintf "admitted per flooding source: %.1f in %.0f s = %.2f/s (token bucket alone: %d + %.0f/s x %.0f s = %.0f; iptables recent: about %d, then nothing while the flood lasts)",
      $per, $f->{secs}, $per_s, $BURST, $RATE, $f->{secs}, $BURST + $RATE * $f->{secs}, $PF_COUNT );
ok( "the flood was actually sent above the rate (over 2x the rate per source)", $f->{sent} / $NF / ( $f->{secs} || 1 ) > 2 * $RATE, "per source " . sprintf( '%.1f/s', $f->{sent} / $NF / ( $f->{secs} || 1 ) ) );
ok( "a polite source (1 connection/s) is never refused during the flood ($f->{polite_ok} ok, $f->{polite_fail} failed)", $f->{polite_fail} == 0 && $f->{polite_ok} >= $SECS - 2 );
ok( "the rhits set holds one element per flooding source during the flood ($f->{set})", $f->{set} >= $NF * 0.95 && $f->{set} <= $NF + 1 );
my $bound = $RATE * 1.25 + $BURST / $SECS;
ok( "a flooding source gets through at the configured rate plus its first burst (measured " . sprintf( '%.2f', $per_s ) . "/s; bound " . sprintf( '%.2f', $bound ) . "/s = 1.25 x $RATE/s + $BURST / $SECS s)", $per_s <= $bound );
my $add_per_s = $per_s;    # (production: update)
sleep $PF_SECS + 2;
ok( "after the flood, the flood's set entries expire ($PF_SECS s timeout)", set_count( 'rhits_' ) <= 1, "left " . set_count( 'rhits_' ) );
my ( $after ) = inns( 'cli', $PY, '-c', "import socket\ns=socket.socket(); s.settimeout(2); s.bind(('10.80.0.1',0))\ntry:\n s.connect(('10.79.0.1',$PF_PORT)); print('ok')\nexcept OSError: print('fail')" );
ok( "and a source that flooded is admitted again", $after =~ /ok/ );
stop( @kids ); unlink "$WORK/srv80.status";

print "== PORTFLOOD, control: the same flood with the rate set refreshed by \"add\", as before the fix (test-only rewrite)\n";
topo(); %REWRITE = ( add => 1 ); load_rules(); %REWRITE = ();
my $u = flood_run( 'add', $NF, $PPS, $SECS );
my $u_per_s = $u->{acc} / $NF / $u->{secs};
info( sprintf "admitted per flooding source with add: %.1f in %.0f s = %.2f/s (with update: %.2f/s)", $u->{acc} / $NF, $u->{secs}, $u_per_s, $add_per_s );
ok( "control: with add the source gets a fresh burst every $PF_SECS s and the check above would fail (" . sprintf( '%.2f', $u_per_s ) . "/s > bound)", $u_per_s > $bound );
stop( @kids ); unlink "$WORK/srv80.status";

print "== PORTFLOOD: many sources under the rate (no false positives at scale)\n";
topo(); load_rules();
my ( $NM, $PPSM, $SECSM ) = ( 20000, 40000, 20 );   # 2 SYNs/s per source, half the rate
my $m = flood_run( 'many', $NM, $PPSM, $SECSM );
info( sprintf "%d SYNs from %d sources in %.1f s (%.0f/s); dropped by PORTFLOOD %d; rhits elements %d", $m->{sent}, $NM, $m->{secs}, $m->{sent} / ( $m->{secs} || 1 ), $m->{drop}, $m->{set} );
my $per_m = $m->{sent} / $NM / ( $m->{secs} || 1 );
ok( "the per-source rate stayed under the limit (" . sprintf( '%.2f', $per_m ) . "/s < $RATE/s)", $per_m < $RATE );
ok( "nothing is dropped when every source stays under the rate ($m->{drop} dropped)", $m->{drop} == 0 );
ok( "the rhits set tracks all $NM sources ($m->{set})", $m->{set} >= $NM * 0.95 );
stop( @kids ); unlink "$WORK/srv80.status";
}

# ---------------------------------------------------------------------------------------------------------------
if ( $ONLY{full} ) {
print "== a full per-source set (caps lowered to 1,000 for the test; csf uses 1,048,576 for CONNLIMIT and 65,535 for PORTFLOOD)\n";
topo(); %REWRITE = ( size => 1000 ); load_rules(); %REWRITE = ();
spawn( 'fw', 'srv81', $PY, $HELPER, 'server', '10.79.0.1', $CL_PORT, "$WORK/srv81.status" );
sleep 0.5; client_start();
$r = parse( client( "open 10.79.0.1 $CL_PORT 1 1000 1 10" ) );
ok( "CONNLIMIT: 1,000 sources with one connection each fill the set (ok $r->{ok}; elements " . set_count( 'connlimit_' ) . ")", $r->{ok} == 1000 );
$r = parse( client( "open 10.79.0.1 $CL_PORT 2000 1 6 5" ) );
my $full_cl = "a 1,001st source opening 6 connections: ok $r->{ok}, refused $r->{refused}";
info( "CONNLIMIT, set full: $full_cl" );
ok( "CONNLIMIT, set full: the new source is NOT limited (the set cannot take it, the rule does not match; documented)", $r->{ok} == 6 && $r->{refused} == 0, $full_cl );
$r = parse( client( "open 10.79.0.1 $CL_PORT 1 1 5 5" ) );
ok( "CONNLIMIT, set full: a source already in the set is still limited (ok $r->{ok}, refused $r->{refused})", $r->{ok} == $CL_LIM - 1 && $r->{refused} == 3 );
client( 'closeall' ); client_stop();
# PORTFLOOD: fill the rate set with 1,000 sources (one SYN each), then flood from another source within the timeout
my $acc0 = accepted( $PF_PORT );
inns( 'cli', $PY, $HELPER, 'flood', '10.79.0.1', $PF_PORT, 1, 1000, 5000, 0.2 );
my $filled = set_count( 'rhits_' );
my $acc1 = accepted( $PF_PORT );
inns( 'cli', $PY, $HELPER, 'flood', '10.79.0.1', $PF_PORT, 5000, 1, 500, 0.2 );
my $sent_x = 100;
my $acc2 = accepted( $PF_PORT );
info( "PORTFLOOD, set full ($filled elements): a new source sent about $sent_x SYNs in 0.2 s, admitted " . ( $acc2 - $acc1 ) );
ok( "PORTFLOOD: the 1,000 sources fill the rate set ($filled)", $filled >= 990 );
ok( "PORTFLOOD, set full: the new source is NOT limited (admitted well over $PF_COUNT; documented)", $acc2 - $acc1 > 2 * $PF_COUNT, "admitted " . ( $acc2 - $acc1 ) );
stop( @kids );
}

print "\nRESULT: ", $n - $fail, "/$n passed\n";
exit( $fail ? 1 : 0 );
