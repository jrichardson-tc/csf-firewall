#!/usr/bin/perl
# Real-traffic test of the IPv6 side of the nft backend, on a test box, as root.
#
#   CSF_LIB=/path/to/lib perl nft-ipv6-behavior.pl
#
# Covers what the IPv4 tests (nft-phase4-behavior.pl, nft-connlimit-behavior.pl) cover, for `table ip6`: FTP helper
# (EPSV), PORTFLOOD, PORTKNOCKING and CONNLIMIT, driven with real TCP connections over the IPv6 loopback. The rules are
# csf's own ip6tables command sequences, rendered by the real backend into a scratch table (ip6 csftest_p6).
#
# Extra source addresses: "a different source is not affected" needs more than ::1, so fd00:c5f::2 .. ::9 are added to
# lo as /128 addresses for the duration of the run and removed on exit (this is the only system change besides the table).
#
# Blast radius: as in nft-phase4-behavior.pl. The runner below refuses to load a script in which any rule of a hooked
# chain is not limited to the loopback interface, so only loopback traffic to the test ports can match. OUTPUT/FORWARD
# filter base chains are made inert. The table and the addresses are removed on exit, also on die/Ctrl-C.
use strict; use warnings;
BEGIN { unshift @INC, $ENV{CSF_LIB} || "/usr/local/csf/lib" }
use ConfigServer::Firewall;
use IPC::Open3; use Symbol 'gensym'; use File::Temp qw(tempfile);
use IO::Socket::IP; use IO::Select;
use POSIX ();
use Time::HiRes qw(sleep time);
my $PARENT = $$;

my $NFT = '/usr/sbin/nft';
my $IP  = '/usr/sbin/ip';
my $T   = 'csftest_p6';
my $V6  = '/sbin/ip6tables';
my @ADDR = map { "fd00:c5f::$_" } 2 .. 9;
my ( $fail, $n ) = ( 0, 0 );
my @kids;
my @added;

sub raw { my ( @a ) = @_; my $err = gensym; my $pid = open3( my $w, my $r, $err, $NFT, @a ); close $w;
          my $o = do { local $/; <$r> } // ''; my $e = do { local $/; <$err> } // ''; waitpid $pid, 0; return ( $o . $e, $? >> 8 ) }

sub runner
{
    my ( $argv, $stdin ) = @_;
    my @a = @{ $argv };
    die "refusing non-nft binary" unless $a[0] eq $NFT;
    for ( @a[ 1 .. $#a ] ) { s/^csf$/$T/ }
    my $scr;
    if ( defined $stdin )
    {
        $scr = $stdin;
        $scr =~ s/\b(table|ip|ip6|inet) csf\b/$1 $T/g;
        $scr =~ s{type \w+ hook (?:output|forward) priority 0;\s*(?:policy \w+;)?}{}g;        # filter OUTPUT/FORWARD: inert
        my @hooks = $scr =~ /\bhook (\w+)/g;
        die "SAFETY: unexpected hooks [@hooks]" if grep { !/^(?:input|prerouting|output)$/ } @hooks;
        die "SAFETY: foreign table" if grep { $_ ne $T } $scr =~ /\b(?:table|set|chain|ct helper)\s+(?:ip6?|inet)\s+(\S+)/g;

        # every rule of a hooked chain must be limited to the loopback interface
        my ( $chain, $hooked ) = ( '', 0 );
        for my $line ( split /\n/, $scr )
        {
            if    ( $line =~ /^\s*chain (\w+) \{/ )           { ( $chain, $hooked ) = ( $1, 0 ) }
            elsif ( $line =~ /^\s*type \w+ hook \w+ priority / ) { $hooked = 1 }
            elsif ( $line =~ /^\s*\}\s*$/ )                   { ( $chain, $hooked ) = ( '', 0 ) }
            elsif ( $hooked and $line =~ /\S/ and $line !~ /^\s*(?:set|ct helper|type|flags|size|timeout|l3proto|elements)\b/ )
            {
                die "SAFETY: unscoped rule in hooked chain $chain: $line" unless $line =~ /(?:iifname|oifname) "lo"/;
            }
        }
    }
    die "SAFETY: ruleset in argv" if grep { /^ruleset$/ } @a;
    my ( $fh, $file );
    if ( defined $scr ) { ( $fh, $file ) = tempfile( UNLINK => 1 ); print $fh $scr; close $fh; for ( @a ) { $_ = $file if $_ eq '-' } }
    my $err = gensym; my $pid = open3( my $w, my $r, $err, @a ); close $w;
    my @o = <$r>; my @e = <$err>; waitpid $pid, 0; chomp for @o, @e;
    return ( [ @o, @e ], $? >> 8 );
}

sub mkfw { ConfigServer::Firewall->new( { FIREWALL_BACKEND => 'nft', NFT => $NFT, IPTABLES => '/sbin/iptables', IP6TABLES => $V6, IPV6 => 1 }, runner => \&runner ) }
sub ok($$;$) { my ( $name, $cond, $detail ) = @_; $n++; if ( $cond ) { print "PASS  $name\n" } else { $fail++; print "FAIL  $name\n"; print "      $detail\n" if defined $detail } }

sub cleanup
{
    kill 'TERM', @kids if @kids; @kids = ();
    raw( 'delete', 'table', 'ip6', $T ); raw( 'delete', 'table', 'ip', $T );      # the backend always emits both families
    system( $IP, '-6', 'addr', 'del', "$_/128", 'dev', 'lo' ) for @added; @added = ();
}
END
{
    POSIX::_exit( 0 ) if $$ != $PARENT;
    my $rc = $?; cleanup();
    my ( $t ) = raw( 'list', 'tables' ); my $addr = `$IP -6 addr show dev lo 2>&1`;
    print "CLEANUP: $T table left: ", ( $t =~ /\Q$T\E/ ? "YES" : "none" ), "; test addresses left: ", ( $addr =~ /fd00:c5f/ ? "YES" : "none" ), "\n";
    $? = $rc;
}
$SIG{INT} = $SIG{TERM} = sub { exit 2 };
{ my ( $t ) = raw( 'list', 'tables' ); die "table $T already exists" if $t =~ /\Q$T\E/ }

# test addresses on lo; ip6 loopback must exist at all
{
    my $have = `$IP -6 addr show dev lo 2>&1`;
    die "no IPv6 on lo (::1); this test needs IPv6 enabled" unless $have =~ /inet6 ::1\//;
    for my $a ( @ADDR )
    {
        system( $IP, '-6', 'addr', 'add', "$a/128", 'dev', 'lo', 'nodad' ) == 0 or die "cannot add $a to lo";
        push @added, $a;
    }
}

# load a set of ip6tables-syntax commands as csf would: one atomic transaction
sub load_rules
{
    my ( @cmds ) = @_;
    my $fw = mkfw();
    $fw->begin;
    foreach my $c ( @cmds ) { my @e = $fw->rule( 6, $c ); die "rule [$c]: @e" if @e }
    my @err = $fw->commit;
    die "commit: @err" if @err;
    return $fw;
}

sub try_connect { my ( $dst, $port, $src, $to ) = @_; my %o = ( PeerAddr => $dst, PeerPort => $port, Proto => 'tcp', Timeout => $to // 0.5 ); $o{LocalAddr} = $src if $src; return IO::Socket::IP->new( %o ) }

sub accept_and_close_listener
{
    my ( $addr, $port ) = @_;
    my $l = IO::Socket::IP->new( LocalAddr => $addr, LocalPort => $port, Listen => 128, ReuseAddr => 1 ) or die "listen [$addr]:$port: $!";
    my $pid = fork; die unless defined $pid;
    if ( !$pid ) { $SIG{TERM} = sub { POSIX::_exit( 0 ) }; my $sel = IO::Select->new( $l ); while ( 1 ) { for my $f ( $sel->can_read( 0.5 ) ) { my $c = $l->accept or next; close $c } } POSIX::_exit( 0 ) }
    push @kids, $pid; close $l; return $pid;
}

sub accept_and_hold_listener
{
    # keeps every accepted connection open until the client closes it, then closes its own side too
    # (a half-closed connection still counts as live to conntrack, and so to connlimit)
    my ( $addr, $port ) = @_;
    my $l = IO::Socket::IP->new( LocalAddr => $addr, LocalPort => $port, Listen => 128, ReuseAddr => 1 ) or die "listen [$addr]:$port: $!";
    my $pid = fork; die unless defined $pid;
    if ( !$pid )
    {
        $SIG{TERM} = sub { POSIX::_exit( 0 ) };
        my $sel = IO::Select->new( $l );
        while ( 1 )
        {
            for my $f ( $sel->can_read( 0.2 ) )
            {
                if ( $f == $l ) { my $c = $l->accept or next; $sel->add( $c ) }
                else { my $buf; my $r = sysread( $f, $buf, 1024 ); if ( !$r ) { $sel->remove( $f ); close $f } }
            }
        }
    }
    push @kids, $pid; close $l; return $pid;
}

# =====================================================================================================================
print "== 1. FTP helper over IPv6: an EPSV data connection is admitted only because of the helper\n";
# csf: ip6tables -t raw -A PREROUTING / OUTPUT -p tcp --dport 21 -j CT --helper ftp ; -m state --state RELATED -m helper --helper ftp -j ACCEPT
{
    my ( $CTL, $DATA ) = ( 2122, 40010 );
    my @closed = ( "$V6 -A INPUT -i lo -p tcp --dport 40000:40099 -m state --state NEW -j DROP" );
    my @accept = ( "$V6 -A INPUT -i lo -m state --state RELATED -m helper --helper ftp -j ACCEPT" );
    my @assign = ( "$V6 -t raw -A PREROUTING -i lo -p tcp --dport $CTL -j CT --helper ftp",
                   "$V6 -t raw -A OUTPUT -o lo -p tcp --dport $CTL -j CT --helper ftp" );

    # does the helper module load by itself when the rules ask for a helper object? (csf also runs modprobe)
    my $loaded = sub { open my $m, '<', '/proc/modules' or return 0; my $f = grep { /^nf_conntrack_ftp / } <$m>; close $m; return $f ? 1 : 0 };
    my $was = $loaded->();
    my $unloaded = 0;
    if ( $was ) { system( '/sbin/modprobe', '-r', 'nf_nat_ftp', 'nf_conntrack_ftp' ) == 0 and $unloaded = !$loaded->() }
    print "      nf_conntrack_ftp: ", ( $was ? ( $unloaded ? "was loaded, unloaded for the test" : "was loaded and could not be unloaded (in use)" ) : "was not loaded" ), "\n";

    my $srv  = IO::Socket::IP->new( LocalAddr => '::1', LocalPort => $CTL,  Listen => 16, ReuseAddr => 1 ) or die "ftp listen: $!";
    my $data = IO::Socket::IP->new( LocalAddr => '::1', LocalPort => $DATA, Listen => 16, ReuseAddr => 1 ) or die "data listen: $!";
    my $pid = fork; die unless defined $pid;
    if ( !$pid )
    {
        $SIG{TERM} = sub { POSIX::_exit( 0 ) };
        my $sel = IO::Select->new( $srv, $data );
        while ( 1 )
        {
            for my $f ( $sel->can_read( 0.3 ) )
            {
                if    ( $f == $srv )  { my $c = $srv->accept or next; $c->autoflush( 1 ); print $c "220 ready\r\n"; $sel->add( $c ) }
                elsif ( $f == $data ) { my $c = $data->accept or next; print $c "data\r\n"; close $c }
                else { my $buf; my $r = sysread( $f, $buf, 1024 ); if ( !$r ) { $sel->remove( $f ); close $f } elsif ( $buf =~ /^EPSV/i ) { print $f "229 Entering Extended Passive Mode (|||$DATA|)\r\n" } }
            }
        }
    }
    push @kids, $pid; close $srv; close $data;
    sleep 0.3;

    my $session = sub
    {
        my $c = try_connect( '::1', $CTL, undef, 2 ) or return ( undef, "control connection failed: $!" );
        my $greet = <$c>; print $c "EPSV\r\n"; my $reply = <$c>;
        return ( undef, "bad EPSV reply [" . ( $reply // '' ) . "]" ) unless $reply and $reply =~ /^229 .*\(\|\|\|(\d+)\|\)/;
        my $d = try_connect( '::1', $1, undef, 1.5 );
        my $line = $d ? <$d> : undef;
        close $d if $d; close $c;
        return ( $d ? 1 : 0, $d ? 'connected' : "data connection: $!" );
    };

    load_rules( @closed );
    my ( $r0, $why0 ) = $session->();
    ok( 'without the helper the EPSV data connection is blocked', defined $r0 && $r0 == 0, $why0 );

    load_rules( @assign, @accept, @closed );
    ok( 'the helper module is loaded after the rules were (autoload, or it was already there)', $loaded->() == 1 );
    my ( $r1, $why1 ) = $session->();
    ok( 'with CT --helper + "ct helper ftp" RELATED accept the EPSV data connection is admitted', defined $r1 && $r1 == 1, $why1 );

    my ( $out ) = raw( 'list', 'table', 'ip6', $T ); ( my $oneline = $out ) =~ s/\s+/ /g;
    ok( 'the kernel lists an ip6 helper object', $oneline =~ /ct helper csf_ftp \{[^}]*l3proto ip6/, substr( $oneline, 0, 300 ) );

    my $direct = try_connect( '::1', $DATA, undef, 1 );
    ok( 'a direct connection to the data port, without an EPSV exchange, is still blocked', !$direct );
    close $direct if $direct;
    kill 'TERM', $pid;
}

# =====================================================================================================================
print "== 2. PORTFLOOD 54601;tcp;4;10 over IPv6 -> bucket of 3, entries expire after 10 s\n";
{
    my $port = 54601;
    my @pf = ( "$V6 -N PORTFLOOD",
               "$V6 -A INPUT -i lo -p tcp --dport $port -m state --state NEW -m recent --set --name $port",
               "$V6 -A INPUT -i lo -p tcp --dport $port -m state --state NEW -m recent --update --seconds 10 --hitcount 4 --name $port -j PORTFLOOD",
               "$V6 -A PORTFLOOD -j DROP" );
    load_rules( @pf );
    accept_and_close_listener( '::1', $port ); sleep 0.3;

    my $burst = sub { my ( $k, $src ) = @_; my $ok = 0; for ( 1 .. $k ) { my $s = try_connect( '::1', $port, $src, 0.4 ); if ( $s ) { $ok++; close $s } } return $ok };

    my $a = $burst->( 8 );
    ok( '8 rapid new connections: the first 3 are admitted, the rest dropped', $a == 3, "admitted=$a" );
    my $other = $burst->( 1, $ADDR[0] );
    ok( 'a different IPv6 source address is not affected by the flooding one', $other == 1, "admitted=$other" );
    sleep 11;
    my $c = $burst->( 8 );
    ok( 'after the 10 s window the entry has expired: a fresh bucket of 3', $c == 3, "admitted=$c" );

    my ( $out ) = raw( 'list', 'table', 'ip6', $T );
    ok( 'the bucket set is an ipv6_addr set', $out =~ /set rhits_\w+ \{\s*type ipv6_addr/s, substr( $out, 0, 200 ) );
}

# =====================================================================================================================
print "== 3. PORTKNOCKING 54610;TCP;5;54611;54612;54613 over IPv6 (timeout 5 s)\n";
{
    my ( $port, @steps ) = ( 54610, 54611, 54612, 54613 );
    my $N = '-m state --state NEW'; my $T_O = 5; my $name = "PK_$port";
    my @pk;
    for my $step ( 1 .. 3 )
    {
        my $dp = $steps[ $step - 1 ];
        if ( $step == 1 )
        {
            push @pk, "$V6 -A INPUT -i lo -p tcp --dport $dp $N -m recent --set --name ${name}_S$step", "$V6 -A INPUT -i lo -p tcp --dport $dp $N -j DROP";
        }
        else
        {
            my $p = $step - 1;
            push @pk, "$V6 -N ${name}_S${step}_IN", "$V6 -A ${name}_S${step}_IN -m recent --name ${name}_S$p --remove", "$V6 -A ${name}_S${step}_IN -m recent --name ${name}_S$step --set",
                      "$V6 -A ${name}_S${step}_IN -j DROP",
                      "$V6 -A INPUT -i lo -p tcp --dport $dp $N -m recent --rcheck --seconds $T_O --name ${name}_S$p -j ${name}_S${step}_IN";
        }
    }
    push @pk, "$V6 -A INPUT -i lo -p tcp --dport $port $N -m recent --rcheck --seconds $T_O --name ${name}_S3 -j ACCEPT",
              "$V6 -A INPUT -i lo -p tcp --dport $port $N -j DROP";
    my $fw = load_rules( @pk );
    accept_and_close_listener( '::1', $port ); sleep 0.3;

    my $knock = sub { my ( $src, @ports ) = @_; for my $p ( @ports ) { my $s = try_connect( '::1', $p, $src, 0.15 ); close $s if $s; sleep 0.05 } };
    my $door  = sub { my ( $src ) = @_; my $s = try_connect( '::1', $port, $src, 0.4 ); my $o = $s ? 1 : 0; close $s if $s; return $o };

    ok( 'the port is closed to someone who has not knocked', $door->( '::1' ) == 0 );
    $knock->( '::1', @steps );
    ok( 'knocking 54611, 54612, 54613 in order opens the port for that source', $door->( '::1' ) == 1 );
    ok( 'and not for another IPv6 source address', $door->( $ADDR[1] ) == 0 );
    $knock->( $ADDR[2], reverse @steps );
    ok( 'the knocks in the wrong order do not open it', $door->( $ADDR[2] ) == 0 );
    $knock->( $ADDR[3], $steps[0], $steps[2] );
    ok( 'skipping the middle knock does not open it', $door->( $ADDR[3] ) == 0 );

    my @saved = $fw->save( 6 ); my $saved = join "\n", @saved;
    ok( 'save() drops the knock entries but keeps the ipv6 lists', $saved !~ /^\s*elements\s*=/m && scalar( () = $saved =~ /set recent_PK_54610_S[123] \{[^}]*ipv6_addr/gs ) == 3, join( ' / ', grep { /elements|expires/ } @saved ) );
    my @re = $fw->restore( 6, \@saved );
    ok( 'restore() of the saved text is accepted by the kernel', !@re, "@re" );
    $knock->( $ADDR[4], @steps );
    ok( 'a new knock after the restore works again', $door->( $ADDR[4] ) == 1 );
    sleep 6;
    ok( 'the opening expires after the 5 s timeout', $door->( $ADDR[4] ) == 0 );
}

# =====================================================================================================================
print "== 4. CONNLIMIT 54620;3 over IPv6 -> a 4th simultaneous connection from one source is refused\n";
{
    my ( $port, $lim ) = ( 54620, 3 );
    load_rules( "$V6 -N CONNLIMIT",
                "$V6 -A INPUT -i lo -p tcp --syn --dport $port -m connlimit --connlimit-above $lim -j CONNLIMIT",
                "$V6 -A CONNLIMIT -p tcp -j REJECT --reject-with tcp-reset" );
    accept_and_hold_listener( '::1', $port ); sleep 0.3;

    my @held; for ( 1 .. $lim ) { my $s = try_connect( '::1', $port, undef, 1 ); push @held, $s if $s }
    ok( "the first $lim connections from ::1 are admitted", @held == $lim, scalar( @held ) . " admitted" );
    my $fourth = try_connect( '::1', $port, undef, 1 );
    ok( 'the 4th simultaneous connection from the same source is refused', !$fourth );
    close $fourth if $fourth;
    my $other = try_connect( '::1', $port, $ADDR[5], 1 );
    ok( 'a different IPv6 source is still admitted', $other ? 1 : 0 );
    close $other if $other;
    close $_ for @held; @held = ();
    sleep 1;
    my $again = try_connect( '::1', $port, undef, 1 );
    ok( 'after the connections are closed the source is admitted again', $again ? 1 : 0 );
    close $again if $again;

    my ( $out ) = raw( 'list', 'table', 'ip6', $T );
    ok( 'the counter set is an ipv6_addr set', $out =~ /set connlimit_\w+ \{\s*type ipv6_addr/s, substr( $out, 0, 200 ) );
}

print "\nRESULT: ", $n - $fail, "/$n passed", ( $fail ? "  ($fail FAILED)" : '' ), "\n";
exit( $fail ? 1 : 0 );
