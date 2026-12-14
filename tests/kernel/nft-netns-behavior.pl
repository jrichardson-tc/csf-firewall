#!/usr/bin/perl
# Real-traffic test of NAT (csf.redirect, Messenger, SMTP_REDIRECT) and of real FTP clients and a real FTP server
# through csf's FTP helper rules, on a test box, as root.
#
#   CSF_LIB=/path/to/lib perl nft-netns-behavior.pl
#
# Three network namespaces are joined by veth pairs:
#
#     csfns_cli  10.77.1.2  --  10.77.1.1 (+ .9)  csfns_fw  10.77.2.1  --  10.77.2.2  csfns_srv
#                fd00:c5f:77:1::2   fd00:c5f:77:1::1        fd00:c5f:77:2::1   fd00:c5f:77:2::2
#
# csf's rules (built by the real backend, from the same iptables command lines csf.pl issues) are loaded into the
# firewall namespace as table `csf`. A namespace has its own netfilter state, so nothing here touches the host's
# ruleset: every nft call is wrapped as `ip netns exec csfns_fw nft ...` and the runner below refuses anything else.
# The FTP server is the real pure-ftpd (the one cPanel ships), run anonymous-only in a namespace with a private bind
# mount over /var/ftp; the clients are curl and the system ftp.
#
# Needs: root, ip (iproute2), nft, perl, curl, ftp, pure-ftpd, unshare. Leaves nothing behind (the namespaces, their
# processes and the scratch directory are removed on exit); the host's `nft list ruleset` is compared before/after.
use strict; use warnings;
BEGIN { unshift @INC, $ENV{CSF_LIB} || "/usr/local/csf/lib" }
use ConfigServer::Firewall;
use IPC::Open3; use Symbol 'gensym'; use File::Temp qw(tempfile tempdir);
use Digest::MD5 qw(md5_hex);
use POSIX ();
use Time::HiRes qw(sleep time);
my $PARENT = $$;

my $NFT = '/usr/sbin/nft';
my $IP  = '/usr/sbin/ip'; $IP = '/sbin/ip' unless -x $IP;
my $PFTPD = $ENV{PUREFTPD} || '/usr/sbin/pure-ftpd';
my ( $fail, $n, $skip ) = ( 0, 0, 0 );
my @kids;
my %NS = map { $_ => "csfns_$_" } qw( cli fw srv );
my $WORK = tempdir( 'csfns-XXXXXX', DIR => $ENV{CSF_TMP} || $ENV{HOME} || '/root', CLEANUP => 0 );

sub ok($$;$) { my ( $name, $cond, $detail ) = @_; $n++; if ( $cond ) { print "PASS  $name\n" } else { $fail++; print "FAIL  $name\n"; print "      $detail\n" if defined $detail; debug_dump() if $ENV{CSF_DEBUG} } }
sub debug_dump
{
    for my $f ( glob "$WORK/ftpd.*.log" ) { open my $h, '<', $f or next; my @l = <$h>; print "      [$f] ", join( '', @l[ ( @l > 6 ? $#l - 5 : 0 ) .. $#l ] ) }
    for my $ns ( qw( fw srv ) ) { my ( $o ) = inns( $ns, 'ss', '-ltn' ); print "      [$ns listening]\n", join( '', map { "        $_\n" } grep { /:21\b|:400/ } split /\n/, $o ) }
    my ( $c ) = cmd( 'sh', '-c', "$IP netns exec $NS{fw} cat /proc/net/nf_conntrack 2>&1 | grep -E 'dport=(21|400)' | tail -6" ); print "      [fw conntrack]\n$c";
    my ( $d ) = cmd( 'sh', '-c', "dmesg 2>/dev/null | tail -3" ); print "      [dmesg] $d";
}
sub skipped { my ( $name, $why ) = @_; $skip++; print "SKIP  $name ($why)\n" }

# run a command (list form) and return ( output, exit code ); never through a shell
sub cmd
{
    my ( @a ) = @_; my $err = gensym;
    my $pid = open3( my $w, my $r, $err, @a ); close $w;
    my $o = do { local $/; <$r> } // ''; my $e = do { local $/; <$err> } // ''; waitpid $pid, 0;
    return ( $o . $e, $? >> 8 );
}
sub inns { my ( $ns, @a ) = @_; return cmd( $IP, 'netns', 'exec', $NS{$ns}, @a ) }

# the backend's tool runner: nft, inside the firewall namespace only
sub runner
{
    my ( $argv, $stdin ) = @_;
    my @a = @{ $argv };
    die "refusing non-nft binary" unless $a[0] eq $NFT;
    die "SAFETY: ruleset in argv" if grep { /^ruleset$/ } @a;
    my ( $fh, $file );
    if ( defined $stdin ) { ( $fh, $file ) = tempfile( UNLINK => 1, DIR => $WORK ); print $fh $stdin; close $fh; for ( @a ) { $_ = $file if $_ eq '-' } }
    my ( $out, $rc ) = cmd( $IP, 'netns', 'exec', $NS{fw}, @a );
    my @o = split /\n/, $out;
    return ( [ @o ], $rc );
}
sub mkfw { ConfigServer::Firewall->new( { FIREWALL_BACKEND => 'nft', NFT => $NFT, IPTABLES => '/sbin/iptables', IP6TABLES => '/sbin/ip6tables', IPV6 => 1 }, runner => \&runner ) }

# load csf-style command lines as csf would: one atomic transaction, replacing the previous table
sub load_rules
{
    my ( @cmds ) = @_;
    my $fw = mkfw();
    $fw->begin;
    foreach my $c ( @cmds ) { my @e = $fw->rule( 1, $c ); die "rule [$c]: @e" if @e }
    my @err = $fw->commit;
    die "commit: @err" if @err;
    return $fw;
}

# background processes inside a namespace, each in its own process group
sub spawn
{
    my ( $ns, @a ) = @_;
    my $pid = fork; die "fork: $!" unless defined $pid;
    if ( !$pid )
    {
        POSIX::setsid();
        open STDIN, '<', '/dev/null'; open STDOUT, '>', "$WORK/spawn.$$.out"; open STDERR, '>&', \*STDOUT;
        exec( $IP, 'netns', 'exec', $NS{$ns}, @a ) or POSIX::_exit( 127 );
    }
    push @kids, $pid; return $pid;
}
sub stop
{
    my ( @p ) = @_;
    for my $p ( @p )
    {
        kill 'TERM', -$p; kill 'TERM', $p;
        my $t = time; 1 while !waitpid( $p, POSIX::WNOHANG() ) and time - $t < 3 and !sleep 0.05;
        if ( waitpid( $p, POSIX::WNOHANG() ) == 0 and kill( 0, $p ) ) { kill 'KILL', -$p; kill 'KILL', $p; waitpid $p, 0 }
        @kids = grep { $_ != $p } @kids;
    }
}

my $PERL = $^X;
my $LISTEN = q{use IO::Socket::IP; $|=1; my ($tag,$addr,$port,$proto)=@ARGV;
  if ($proto eq 'udp') { my $s=IO::Socket::IP->new(LocalAddr=>$addr,LocalPort=>$port,Proto=>'udp',ReuseAddr=>1) or die "udp $addr $port: $!";
     while (1) { my $buf; my $from=$s->recv($buf,512) or next; $s->send("$tag\n",0,$from) } }
  my $l=IO::Socket::IP->new(LocalAddr=>$addr,LocalPort=>$port,Listen=>16,ReuseAddr=>1) or die "listen $addr $port: $!";
  while (my $c=$l->accept) { print $c "$tag peer=".$c->peerhost."\n"; close $c }};
my $CONNECT = q{use IO::Socket::IP; my ($h,$p,$proto,$uid)=@ARGV; if ($uid) { $> = $uid; }
  if ($proto eq 'udp') { my $s=IO::Socket::IP->new(PeerAddr=>$h,PeerPort=>$p,Proto=>'udp') or do { print "ERR $!\n"; exit 1 };
     $s->send("hi\n"); my $sel=IO::Select->new($s); if ($sel->can_read(2)) { my $b; $s->recv($b,512); print "$b".'from='.$s->peerhost.':'.$s->peerport."\n" } else { print "ERR timeout\n" } exit 0 }
  my $s=IO::Socket::IP->new(PeerAddr=>$h,PeerPort=>$p,Proto=>'tcp',Timeout=>2) or do { print "ERR $!\n"; exit 1 };
  my $l=<$s>; print $l // "EOF\n"};

sub listen_in { my ( $ns, $tag, $addr, $port, $proto ) = @_; my $pid = spawn( $ns, $PERL, '-e', $LISTEN, $tag, $addr, $port, $proto // 'tcp' ); sleep 0.35; return $pid }
sub connect_from { my ( $ns, $host, $port, $proto, $uid ) = @_; my ( $o ) = inns( $ns, 'timeout', 8, $PERL, '-MIO::Select', '-e', $CONNECT, $host, $port, $proto // 'tcp', $uid // 0 ); chomp $o; return $o }

# ---------------------------------------------------------------------------------------------------------------------
# set-up and tear-down
sub cleanup
{
    stop( @kids ) if @kids;
    for my $ns ( values %NS )
    {
        my ( $pids ) = cmd( $IP, 'netns', 'pids', $ns ); my @p = grep { /^\d+$/ } split ' ', $pids;
        kill 'KILL', @p if @p; sleep 0.1 if @p;
        cmd( $IP, 'netns', 'del', $ns );
    }
    system( 'rm', '-rf', $WORK ) if $WORK and $WORK =~ m{/csfns-\w+$};
}
sub exit_child { POSIX::_exit( 0 ) }
my $host_before;
END
{
    exit_child() if $$ != $PARENT;
    my $rc = $?; cleanup();
    my ( $l ) = cmd( $IP, 'netns', 'list' );
    print "CLEANUP: csfns_ namespaces left: ", ( $l =~ /csfns_/ ? "YES" : "none" ), "\n";
    if ( defined $host_before )
    {
        my ( $after ) = cmd( $NFT, '-s', 'list', 'ruleset' );
        print "CLEANUP: host ruleset ", ( md5_hex( $after ) eq $host_before ? "unchanged" : "CHANGED" ), "\n";
    }
    $? = $rc;
}
$SIG{INT} = $SIG{TERM} = sub { exit 2 };

die "run as root\n" if $>;
for my $b ( $NFT, $IP ) { die "$b not found\n" unless -x $b }
{ my ( $l ) = cmd( $IP, 'netns', 'list' ); die "a csfns_ namespace already exists; remove it first\n" if $l =~ /csfns_/ }
{ my ( $r ) = cmd( $NFT, '-s', 'list', 'ruleset' ); $host_before = md5_hex( $r ) }

cmd( $IP, 'netns', 'add', $NS{$_} ) for qw( cli fw srv );
my @setup = (
    [ qw( link add csfc_c type veth peer name csfc_f ) ],
    [ qw( link add csfs_f type veth peer name csfs_s ) ],
    [ qw( link set csfc_c netns ), $NS{cli} ], [ qw( link set csfc_f netns ), $NS{fw} ],
    [ qw( link set csfs_f netns ), $NS{fw} ],  [ qw( link set csfs_s netns ), $NS{srv} ],
);
for my $c ( @setup ) { my ( $o, $rc ) = cmd( $IP, @{ $c } ); die "ip @{$c}: $o" if $rc }
my %conf = (
    cli => [ 'link set lo up', 'link set csfc_c up', 'addr add 10.77.1.2/24 dev csfc_c', 'addr add fd00:c5f:77:1::2/64 dev csfc_c nodad', 'route add default via 10.77.1.1' ],
    fw  => [ 'link set lo up', 'link set csfc_f up', 'link set csfs_f up', 'addr add 10.77.1.1/24 dev csfc_f', 'addr add 10.77.1.9/24 dev csfc_f', 'addr add fd00:c5f:77:1::1/64 dev csfc_f nodad',
             'addr add 10.77.2.1/24 dev csfs_f', 'addr add fd00:c5f:77:2::1/64 dev csfs_f nodad' ],
    srv => [ 'link set lo up', 'link set csfs_s up', 'addr add 10.77.2.2/24 dev csfs_s', 'addr add fd00:c5f:77:2::2/64 dev csfs_s nodad', 'route add default via 10.77.2.1' ],
);
for my $ns ( qw( cli fw srv ) ) { for my $c ( @{ $conf{ $ns } } ) { my ( $o, $rc ) = inns( $ns, $IP, split ' ', $c ); die "[$ns] ip $c: $o" if $rc } }
inns( 'fw', 'sysctl', '-q', '-w', 'net.ipv4.ip_forward=1' );          # csf.pl writes this when csf.redirect has a DNAT line
{ my ( $o, $rc ) = inns( 'cli', 'ping', '-c', 1, '-W', 2, '10.77.1.1' ); die "namespaces do not talk: $o" if $rc }

# ---------------------------------------------------------------------------------------------------------------------
# the common base of csf's filter ruleset (LF_SPI on, default drop)
my $D   = '/sbin/iptables';
my $D6  = '/sbin/ip6tables';
my @base = (
    "$D -P INPUT DROP", "$D -P FORWARD DROP",
    "$D -A INPUT -i lo -j ACCEPT",
    "$D -A INPUT -p tcp -m state --state RELATED,ESTABLISHED -j ACCEPT", "$D -A INPUT -p udp -m state --state RELATED,ESTABLISHED -j ACCEPT",
    "$D -A INPUT -p icmp --icmp-type echo-request -j ACCEPT",
);
my @base6 = (
    "$D6 -P INPUT DROP", "$D6 -P FORWARD DROP",
    "$D6 -A INPUT -i lo -j ACCEPT",
    "$D6 -A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT",
    "$D6 -A INPUT -p icmpv6 -j ACCEPT",
);

# =====================================================================================================================
print "== 1. REDIRECT (csf.redirect  *|8081|*|8082|tcp, and Messenger-style IPv6)\n";
{
    my $l = listen_in( 'fw', 'fw8082', '0.0.0.0', 8082 );
    my $u = listen_in( 'fw', 'fw5354', '0.0.0.0', 5354, 'udp' );
    my $l6 = listen_in( 'fw', 'fw8093v6', '::', 8093 );

    load_rules( @base, @base6 );
    ok( 'no redirect: port 8081 (no listener, INPUT drop) is not reachable', connect_from( 'cli', '10.77.1.1', 8081 ) =~ /^ERR/ );
    ok( 'port 8082 is closed by INPUT before it is opened', connect_from( 'cli', '10.77.1.1', 8082 ) =~ /^ERR/ );

    # csf.redirect line "*|8081|*|8082|tcp", ETH_DEVICE not set, so no -i; the destination port must also be open in INPUT
    load_rules( @base, @base6, "$D -A INPUT -p tcp --dport 8082 -j ACCEPT", "$D -t nat -A PREROUTING  -p tcp --dport 8081 -j REDIRECT --to-ports 8082" );
    my $r = connect_from( 'cli', '10.77.1.1', 8081 );
    ok( 'client to 8081 is answered by the listener on 8082', $r =~ /^fw8082 peer=10\.77\.1\.2$/, $r );
    $r = connect_from( 'cli', '10.77.1.1', 8082 );
    ok( 'client to 8082 directly still works', $r =~ /^fw8082 /, $r );

    # NAT happens first, INPUT then sees the new port: closing 8082 closes the redirect too
    load_rules( @base, @base6, "$D -t nat -A PREROUTING -p tcp --dport 8081 -j REDIRECT --to-ports 8082" );
    $r = connect_from( 'cli', '10.77.1.1', 8081 );
    ok( 'with INPUT 8082 closed the redirect does not bypass the filter', $r =~ /^ERR/, $r );

    # with -d (the form "10.77.1.1|8081|*|8082|tcp") and -i csfc_f
    load_rules( @base, @base6, "$D -A INPUT -p tcp --dport 8082 -j ACCEPT", "$D -t nat -A PREROUTING -i csfc_f -p tcp -d 10.77.1.1 --dport 8081 -j REDIRECT --to-ports 8082" );
    $r = connect_from( 'cli', '10.77.1.1', 8081 );
    ok( 'with -i and -d the matching destination is redirected', $r =~ /^fw8082 /, $r );
    $r = connect_from( 'cli', '10.77.1.9', 8081 );
    ok( 'another address of the host (10.77.1.9) is not redirected', $r =~ /^ERR/, $r );

    # UDP
    load_rules( @base, @base6, "$D -A INPUT -p udp --dport 5354 -j ACCEPT", "$D -t nat -A PREROUTING -p udp --dport 5353 -j REDIRECT --to-ports 5354" );
    $r = connect_from( 'cli', '10.77.1.1', 5353, 'udp' );
    ok( 'UDP 5353 is redirected to 5354 and the reply comes back from 5353', $r =~ /^fw5354\nfrom=10\.77\.1\.1:5353$/, $r );

    # IPv6, Messenger's  -p tcp -m multiport --dports 8091,8092 -j REDIRECT --to-ports 8093
    load_rules( @base, @base6, "$D6 -A INPUT -p tcp --dport 8093 -j ACCEPT", "$D6 -t nat -A PREROUTING -i csfc_f -p tcp -m multiport --dports 8091,8092 -j REDIRECT --to-ports 8093" );
    $r = connect_from( 'cli', 'fd00:c5f:77:1::1', 8092 );
    ok( 'IPv6 multiport REDIRECT reaches the listener on 8093', $r =~ /^fw8093v6 peer=fd00:c5f:77:1::2$/, $r );
    $r = connect_from( 'cli', 'fd00:c5f:77:1::1', 8095 );
    ok( 'IPv6 port outside the multiport list is not redirected', $r =~ /^ERR/, $r );
    stop( $l, $u, $l6 );
}

# =====================================================================================================================
print "== 2. DNAT + SNAT + FORWARD (csf.redirect  10.77.1.9|8443|10.77.2.2|443|tcp  and  10.77.1.9|*|10.77.2.2|*|tcp)\n";
{
    my $s = listen_in( 'srv', 'srv443', '0.0.0.0', 443 );
    my $s2 = listen_in( 'srv', 'srv9000', '0.0.0.0', 9000 );
    my ( $ipx, $ipy, $in, $out ) = ( '10.77.1.9', '10.77.2.2', '', '' );          # ETH_DEVICE not set, as csf ships
    my $spi_state = '-m state --state';
    my @fwd_tail = ( "$D -A FORWARD $in $spi_state ESTABLISHED,RELATED -j ACCEPT", "$D -A FORWARD $in -j DROP" );
    my @port = ( "$D -t nat -A PREROUTING $in -p tcp -d $ipx --dport 8443 -j DNAT --to-destination $ipy:443",
                 "$D -t nat -A POSTROUTING $out -p tcp -d $ipy -j SNAT --to-source $ipx" );
    my $fwd_port = "$D -A FORWARD $in -p tcp -d $ipy --dport 443 $spi_state NEW -j ACCEPT";

    load_rules( @base, @base6, @port, @fwd_tail );
    my $r = connect_from( 'cli', $ipx, 8443 );
    ok( 'DNAT without a FORWARD accept for the new connection: dropped', $r =~ /^ERR/, $r );

    load_rules( @base, @base6, @port, $fwd_port, @fwd_tail );
    $r = connect_from( 'cli', $ipx, 8443 );
    ok( 'client to 10.77.1.9:8443 reaches the server behind the firewall (port 443)', $r =~ /^srv443 /, $r );
    ok( 'the server sees the firewall address (SNAT --to-source 10.77.1.9), not the client', $r =~ /peer=10\.77\.1\.9$/, $r );
    $r = connect_from( 'cli', $ipx, 8444 );
    ok( 'another port on 10.77.1.9 is not forwarded', $r =~ /^ERR/, $r );
    $r = connect_from( 'cli', '10.77.1.1', 8443 );
    ok( 'the same port on the other address (10.77.1.1) is not forwarded', $r =~ /^ERR/, $r );

    # whole-address form: every port of $ipx goes to $ipy
    my @all = ( "$D -t nat -A PREROUTING $in -p tcp -d $ipx -j DNAT --to-destination $ipy",
                "$D -t nat -A POSTROUTING $out -p tcp -d $ipy -j SNAT --to-source $ipx",
                "$D -A FORWARD $in -p tcp -d $ipy $spi_state NEW -j ACCEPT" );
    load_rules( @base, @base6, @all, @fwd_tail );
    $r = connect_from( 'cli', $ipx, 9000 );
    ok( 'whole-address redirect: any port of 10.77.1.9 reaches the same port on 10.77.2.2', $r =~ /^srv9000 peer=10\.77\.1\.9$/, $r );
    $r = connect_from( 'cli', '10.77.1.1', 9000 );
    ok( 'the firewall own address is not affected', $r =~ /^ERR/, $r );

    # csf also accepts RELATED/ESTABLISHED in FORWARD only while LF_SPI is on: without it the reply direction must
    # not be blocked by the default policy because it belongs to an established connection
    stop( $s, $s2 );
}

# =====================================================================================================================
print "== 3. SMTP_REDIRECT (nat OUTPUT: -j REDIRECT, exempt root and a listed user)\n";
{
    my $me  = listen_in( 'fw',  'localmta', '0.0.0.0', 25 );
    my $rem = listen_in( 'srv', 'remotesmtp', '0.0.0.0', 25 );
    my $uid = 65534; my $uid2 = 65533;
    my @nat = (
        "$D -t nat -I OUTPUT -p tcp -m multiport --dports 25,465,587 -j REDIRECT",
        "$D -t nat -I OUTPUT -p tcp -m multiport --dports 25,465,587 -m owner --uid-owner 0 -j RETURN",
        "$D -t nat -I OUTPUT -p tcp -m multiport --dports 25,465,587 -m owner --uid-owner $uid2 -j RETURN",
    );
    load_rules( @base, @base6 );
    ok( 'before the rules a user can reach the remote smtp port', connect_from( 'fw', '10.77.2.2', 25, 'tcp', $uid ) =~ /^remotesmtp /, connect_from( 'fw', '10.77.2.2', 25, 'tcp', $uid ) );
    load_rules( @base, @base6, @nat );
    my $r = connect_from( 'fw', '10.77.2.2', 25, 'tcp', $uid );
    ok( 'an unlisted user connecting to a remote port 25 is redirected to the local MTA', $r =~ /^localmta /, $r );
    $r = connect_from( 'fw', '10.77.2.2', 25, 'tcp', 0 );
    ok( 'root is exempt (RETURN) and reaches the remote server', $r =~ /^remotesmtp /, $r );
    $r = connect_from( 'fw', '10.77.2.2', 25, 'tcp', $uid2 );
    ok( 'a user listed in SMTP_ALLOWUSER is exempt', $r =~ /^remotesmtp /, $r );
    stop( $me, $rem );
}

# =====================================================================================================================
# FTP: real server and real clients
my $have_ftp = -x $PFTPD && !grep { !-x "/usr/bin/$_" and !-x "/bin/$_" } qw( ftp curl unshare );
my $BIG = "$WORK/ftproot/big.bin";
if ( $have_ftp )
{
    mkdir "$WORK/ftproot"; chmod 0755, "$WORK/ftproot";
    open my $bf, '>', $BIG or die; binmode $bf; my $seed = 12345; my $data = '';
    $data .= pack( 'N', $seed = ( $seed * 1103515245 + 12345 ) & 0xffffffff ) for 1 .. 262144;       # 1 MiB
    print $bf $data; close $bf; chmod 0644, $BIG;
    open my $hf, '>', "$WORK/ftproot/hello.txt" or die; print $hf "hello from pure-ftpd\n"; close $hf; chmod 0644, "$WORK/ftproot/hello.txt";
}
my $BIGMD5 = $have_ftp ? md5_hex( do { open my $f, '<', $BIG or die; binmode $f; local $/; <$f> } ) : '';

# start pure-ftpd anonymous-only in a namespace on $ip:21, with passive ports $pr, over a private /var/ftp
sub ftpd_in
{
    my ( $ns, $ip, $pr ) = @_;
    my $pid = spawn( $ns, 'unshare', '-m', 'sh', '-c', "mount --bind $WORK/ftproot /var/ftp && exec $PFTPD -e -H -S $ip,21 -p $pr -c 20 -C 5 -O clf:$WORK/ftpd.$ns.log" );
    sleep 0.8; return $pid;
}
sub curl_in { my ( $ns, $url, @opt ) = @_; my $out = "$WORK/curl.$ns.out"; unlink $out;
    my ( $o, $rc ) = inns( $ns, 'curl', '-sS', '--max-time', 12, '--connect-timeout', 4, '-o', $out, @opt, $url );
    my $md5 = -s $out ? md5_hex( do { open my $f, '<', $out or die; binmode $f; local $/; <$f> } ) : '';
    return ( $rc, $md5, $o ) }
# the system ftp's `passive` command TOGGLES, and Fedora/RHEL's client starts in passive mode: ask it once
my $FTP_STARTS_PASSIVE = do { my ( $o ) = cmd( 'sh', '-c', "printf 'passive\\nquit\\n' | ftp -n 2>&1" ); $o =~ /Passive mode off/ ? 1 : $o =~ /Passive mode on/ ? 0 : undef };
sub ftp_in
{
    my ( $ns, $host, $mode, $file ) = @_;      # $mode: passive|active
    my $local = "$WORK/ftp.$ns.out"; unlink $local;
    my $toggle = ( $mode eq 'passive' ) == ( $FTP_STARTS_PASSIVE // 1 ) ? '' : "passive\n";
    my $script = "user anonymous csf\@test\nbinary\n${toggle}get $file $local\nquit\n";
    my $in = "$WORK/ftp.$ns.in"; open my $sf, '>', $in or die; print $sf $script; close $sf;
    my ( $o ) = inns( $ns, 'timeout', 25, 'sh', '-c', "ftp -n -v $host < $in 2>&1" );
    my $md5 = -s $local ? md5_hex( do { open my $f, '<', $local or die; binmode $f; local $/; <$f> } ) : '';
    return ( $md5, $o );
}

my @ftp_in_rules = (
    "$D -A INPUT -i csfc_f -p tcp --dport 21 -m state --state NEW -j ACCEPT",          # TCP_IN has 21; the passive range is NOT opened
);
my @helper_rules = (
    "$D -t raw -A PREROUTING -p tcp --dport 21 -j CT --helper ftp",
    "$D -t raw -A OUTPUT -p tcp --dport 21 -j CT --helper ftp",
    "$D -A INPUT -i csfc_f -m state --state RELATED -m helper --helper ftp -j ACCEPT",
    "$D -A OUTPUT -o csfc_f -m state --state RELATED -m helper --helper ftp -j ACCEPT",
);
my @out_rules = (
    "$D -P OUTPUT DROP", "$D -A OUTPUT -o lo -j ACCEPT",
    "$D -A OUTPUT -m state --state ESTABLISHED -j ACCEPT",           # csf's TCP_OUT does not include ports above 1024
    "$D -A OUTPUT -p icmp -j ACCEPT",
);

print "== 4. real FTP (pure-ftpd on the firewall host; curl and ftp clients; csf's helper rules)\n";
if ( !$have_ftp ) { skipped( 'real FTP', 'pure-ftpd, curl, ftp or unshare missing' ) }
else
{
    cmd( $IP, 'netns', 'exec', $NS{fw}, $NFT, 'delete', 'table', 'ip', 'csf' ); cmd( $IP, 'netns', 'exec', $NS{fw}, $NFT, 'delete', 'table', 'ip6', 'csf' );
    my $ftpd = ftpd_in( 'fw', '10.77.1.1', '40000:40009' );
    my ( $rc, $md5, $o ) = curl_in( 'cli', 'ftp://10.77.1.1/hello.txt' );
    # (a first, unfiltered try: the namespace has no rules yet)
    ok( 'sanity: the server answers with no firewall rules at all', $rc == 0 && -s "$WORK/curl.cli.out", "rc=$rc $o" );

    load_rules( @base, @base6, @out_rules, @ftp_in_rules );
    ( $rc, $md5, $o ) = curl_in( 'cli', 'ftp://10.77.1.1/hello.txt', '-I' );
    ok( 'no helper: the control connection works (SIZE answered)', $rc == 0, "rc=$rc $o" );
    ( $rc, $md5, $o ) = curl_in( 'cli', 'ftp://10.77.1.1/big.bin' );
    ok( 'no helper: a passive download is blocked', $rc != 0 && $md5 ne $BIGMD5, "rc=$rc md5=$md5" );
    ( $rc, $md5, $o ) = curl_in( 'cli', 'ftp://10.77.1.1/big.bin', '--ftp-port', '-' );
    ok( 'no helper: an active download (server connects out from port 20) is blocked', $rc != 0 && $md5 ne $BIGMD5, "rc=$rc md5=$md5" );

    load_rules( @base, @base6, @out_rules, @ftp_in_rules, @helper_rules );
    ( $rc, $md5, $o ) = curl_in( 'cli', 'ftp://10.77.1.1/big.bin' );
    ok( 'helper: curl passive (EPSV) downloads 1 MiB intact', $rc == 0 && $md5 eq $BIGMD5, "rc=$rc md5=$md5 $o" );
    ( $rc, $md5, $o ) = curl_in( 'cli', 'ftp://10.77.1.1/big.bin', '--disable-epsv' );
    ok( 'helper: curl passive (PASV) downloads 1 MiB intact', $rc == 0 && $md5 eq $BIGMD5, "rc=$rc md5=$md5 $o" );
    ( $rc, $md5, $o ) = curl_in( 'cli', 'ftp://10.77.1.1/big.bin', '--ftp-port', '-' );
    ok( 'helper: curl active (EPRT) downloads 1 MiB intact', $rc == 0 && $md5 eq $BIGMD5, "rc=$rc md5=$md5 $o" );
    ( $rc, $md5, $o ) = curl_in( 'cli', 'ftp://10.77.1.1/big.bin', '--ftp-port', '-', '--disable-eprt' );
    ok( 'helper: curl active (PORT) downloads 1 MiB intact', $rc == 0 && $md5 eq $BIGMD5, "rc=$rc md5=$md5 $o" );
    ( $rc, $md5, $o ) = curl_in( 'cli', 'ftp://10.77.1.1/' );
    ok( 'helper: a directory listing over the data connection works', $rc == 0 && -s "$WORK/curl.cli.out" && do { open my $f, '<', "$WORK/curl.cli.out"; local $/; <$f> } =~ /big\.bin/, "rc=$rc $o" );

    my ( $m, $log ) = ftp_in( 'cli', '10.77.1.1', 'passive', 'big.bin' );
    ok( 'helper: the system ftp client, passive mode, downloads 1 MiB intact', $m eq $BIGMD5, substr( $log, -300 ) );
    ( $m, $log ) = ftp_in( 'cli', '10.77.1.1', 'active', 'big.bin' );
    ok( 'helper: the system ftp client, active mode, downloads 1 MiB intact', $m eq $BIGMD5, substr( $log, -300 ) );

    # the open passive range is not a hole: a direct connection to a passive port, with no PASV before it, is still dropped
    my $r = connect_from( 'cli', '10.77.1.1', 40003 );
    ok( 'a direct connection to a passive port, without a PASV exchange, is dropped', $r =~ /^ERR/, $r );

    # IPv6: EPSV through the ip6 table (the server listens on v4 only here, so use the v6 helper path with a second server)
    stop( $ftpd );
    $ftpd = spawn( 'fw', 'unshare', '-m', 'sh', '-c', "mount --bind $WORK/ftproot /var/ftp && exec $PFTPD -e -H -S fd00:c5f:77:1::1,21 -p 40000:40009 -c 20 -C 5" ); sleep 0.8;
    my @h6 = ( "$D6 -t raw -A PREROUTING -p tcp --dport 21 -j CT --helper ftp", "$D6 -A INPUT -i csfc_f -m state --state RELATED -m helper --helper ftp -j ACCEPT",
               "$D6 -A INPUT -i csfc_f -p tcp --dport 21 -m state --state NEW -j ACCEPT" );
    load_rules( @base, @base6, @out_rules, @h6 );
    ( $rc, $md5, $o ) = curl_in( 'cli', 'ftp://[fd00:c5f:77:1::1]/big.bin' );
    ok( 'helper over IPv6: curl (EPSV) downloads 1 MiB intact', $rc == 0 && $md5 eq $BIGMD5, "rc=$rc md5=$md5 $o" );
    load_rules( @base, @base6, @out_rules, "$D6 -A INPUT -i csfc_f -p tcp --dport 21 -m state --state NEW -j ACCEPT" );
    ( $rc, $md5, $o ) = curl_in( 'cli', 'ftp://[fd00:c5f:77:1::1]/big.bin' );
    ok( 'IPv6 without the helper: blocked', $rc != 0 && $md5 ne $BIGMD5, "rc=$rc md5=$md5" );
    stop( $ftpd );
}

# =====================================================================================================================
print "== 5. FTP through DNAT (csf.redirect 10.77.1.9|21|10.77.2.2|21|tcp, server behind the firewall)\n";
if ( !$have_ftp ) { skipped( 'FTP through DNAT', 'pure-ftpd, curl, ftp or unshare missing' ) }
else
{
    my $ftpd = ftpd_in( 'srv', '10.77.2.2', '40000:40009' );
    my ( $ipx, $ipy, $in, $out ) = ( '10.77.1.9', '10.77.2.2', '', '' );
    my @redir = ( "$D -t nat -A PREROUTING $in -p tcp -d $ipx --dport 21 -j DNAT --to-destination $ipy:21",
                  "$D -t nat -A POSTROUTING $out -p tcp -d $ipy -j SNAT --to-source $ipx",
                  "$D -A FORWARD $in -p tcp -d $ipy --dport 21 -m state --state NEW -j ACCEPT",
                  "$D -A FORWARD $in -m state --state ESTABLISHED,RELATED -j ACCEPT", "$D -A FORWARD $in -j DROP" );
    my @fhelper = ( "$D -t raw -A PREROUTING -p tcp --dport 21 -j CT --helper ftp" );
    my $url = "ftp://$ipx/big.bin";

    load_rules( @base, @base6, @redir );
    my ( $rc, $md5, $o ) = curl_in( 'cli', "ftp://$ipx/hello.txt", '-I' );          # SIZE/MDTM only: no data connection
    ok( 'the FTP control connection is forwarded to the server behind the firewall', $rc == 0, "rc=$rc $o" );
    ( $rc, $md5, $o ) = curl_in( 'cli', $url );
    ok( 'no helper: the passive data connection to the forwarded server is not forwarded', $rc != 0 && $md5 ne $BIGMD5, "rc=$rc md5=$md5" );

    # nf_nat_ftp: csf.pl loads it together with nf_conntrack_ftp (the kernel does not bring it in by itself).
    # Take it out (if nothing uses it) to show what happens without it, then load it as csf does.
    my $was_loaded = ( cmd( 'sh', '-c', 'grep -q "^nf_nat_ftp " /proc/modules' ) )[1] == 0;
    my $unloaded = $was_loaded && ( cmd( 'modprobe', '-r', 'nf_nat_ftp' ) )[1] == 0;
    load_rules( @base, @base6, @redir, @fhelper );
    if ( $ENV{CSF_HOLD} ) { print "HOLD $ENV{CSF_HOLD}s: namespaces csfns_{cli,fw,srv} are up with the helper rules loaded\n"; sleep $ENV{CSF_HOLD} }       # debugging aid
    if ( $unloaded )
    {
        ( $rc, $md5, $o ) = curl_in( 'cli', $url );
        ok( 'helper but no nf_nat_ftp: the passive data connection is not translated and never reaches the server', $rc != 0 && $md5 ne $BIGMD5, "rc=$rc md5=$md5" );
        cmd( 'modprobe', 'nf_nat_ftp' );                                                     # what csf.pl does with USE_FTPHELPER
    }
    else { skipped( 'behaviour without nf_nat_ftp', $was_loaded ? 'module is in use and cannot be unloaded' : 'module was not loaded to begin with' ); cmd( 'modprobe', 'nf_nat_ftp' ) }
    ( $rc, $md5, $o ) = curl_in( 'cli', $url );
    ok( 'helper + nf_nat_ftp: curl passive (EPSV) through the DNAT downloads 1 MiB intact', $rc == 0 && $md5 eq $BIGMD5, "rc=$rc md5=$md5 $o" );
    ( $rc, $md5, $o ) = curl_in( 'cli', $url, '--disable-epsv', '--no-ftp-skip-pasv-ip' );
    ok( 'helper + nf_nat_ftp: curl using the address in the PASV reply works, because the reply is rewritten', $rc == 0 && $md5 eq $BIGMD5, "rc=$rc md5=$md5 $o" );
    my ( $m, $log ) = ftp_in( 'cli', $ipx, 'passive', 'big.bin' );
    ok( 'helper + nf_nat_ftp: the system ftp client (uses the PASV reply address) downloads 1 MiB intact', $m eq $BIGMD5, substr( $log, -300 ) );
    ( $m, $log ) = ftp_in( 'cli', $ipx, 'active', 'big.bin' );
    ok( 'helper + nf_nat_ftp: the system ftp client in active mode (PORT rewritten) downloads 1 MiB intact', $m eq $BIGMD5, substr( $log, -300 ) );
    cmd( 'modprobe', '-r', 'nf_nat_ftp' ) if $was_loaded == 0;                               # leave the host as it was
    stop( $ftpd );
}

print "\nRESULT: ", $n - $fail, "/$n passed", ( $skip ? ", $skip skipped" : '' ), "\n";
exit( $fail ? 1 : 0 );
