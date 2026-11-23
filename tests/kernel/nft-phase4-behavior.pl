#!/usr/bin/perl
# Real-traffic test of the Phase 4 translations (FTP helper, PORTFLOOD, PORTKNOCKING, --trace), on a test box, as root.
#
#   CSF_LIB=/path/to/lib perl nft-phase4-behavior.pl
#
# It builds csf's own rule sequences with the real backend, in a scratch table (csftest_p4), then drives real TCP
# connections over loopback and checks which are admitted.
#
# Blast radius: hooked chains are INPUT (priority 0), the raw-priority PREROUTING/OUTPUT and the CT_ chains (-199). The runner below refuses to
# load a script in which any rule of a hooked chain is not limited to the loopback interface, so nothing but
# loopback traffic to the high test ports can match. OUTPUT/FORWARD base chains are made inert. The table is deleted on
# exit, also on die/Ctrl-C.
use strict; use warnings;
BEGIN { unshift @INC, $ENV{CSF_LIB} || "/usr/local/csf/lib" }
use ConfigServer::Firewall;
use IPC::Open3; use Symbol 'gensym'; use File::Temp qw(tempfile);
use IO::Socket::IP; use IO::Select;
use POSIX ();
use Time::HiRes qw(sleep time);
my $PARENT = $$;

my $NFT = '/usr/sbin/nft';
my $T   = 'csftest_p4';
my ( $fail, $n ) = ( 0, 0 );
my @kids;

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

sub mkfw { ConfigServer::Firewall->new( { FIREWALL_BACKEND => 'nft', NFT => $NFT, IPTABLES => '/sbin/iptables', IP6TABLES => '/sbin/ip6tables', IPV6 => 1 }, runner => \&runner ) }
sub ok($$;$) { my ( $name, $cond, $detail ) = @_; $n++; if ( $cond ) { print "PASS  $name\n" } else { $fail++; print "FAIL  $name\n"; print "      $detail\n" if defined $detail } }

sub exit_child { POSIX::_exit( 0 ) }
sub cleanup { kill 'TERM', @kids if @kids; @kids = (); raw( 'delete', 'table', 'ip', $T ); raw( 'delete', 'table', 'ip6', $T ) }
END { exit_child() if $$ != $PARENT; my $rc = $?; cleanup(); my ( $t ) = raw( 'list', 'tables' ); print "CLEANUP: $T tables left: ", ( $t =~ /\Q$T\E/ ? "YES" : "none" ), "\n"; $? = $rc }
$SIG{INT} = $SIG{TERM} = sub { exit 2 };
{ my ( $t ) = raw( 'list', 'tables' ); die "table $T already exists" if $t =~ /\Q$T\E/ }

# load a set of iptables-syntax commands as csf would: one atomic transaction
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

# a connection that succeeds or not; DROP'd SYNs time out, so keep the timeout short
sub try_connect { my ( $dst, $port, $src, $to ) = @_; my %o = ( PeerAddr => $dst, PeerPort => $port, Proto => 'tcp', Timeout => $to // 0.5 ); $o{LocalAddr} = $src if $src; return IO::Socket::IP->new( %o ) }

sub accept_and_close_listener
{
    my ( $addr, $port ) = @_;
    my $l = IO::Socket::IP->new( LocalAddr => $addr, LocalPort => $port, Listen => 128, ReuseAddr => 1 ) or die "listen $addr:$port: $!";
    my $pid = fork; die unless defined $pid;
    if ( !$pid ) { $SIG{TERM} = sub { POSIX::_exit( 0 ) }; my $sel = IO::Select->new( $l ); while ( 1 ) { for my $f ( $sel->can_read( 0.5 ) ) { if ( $f == $l ) { my $c = $l->accept or next; close $c } } } POSIX::_exit( 0 ) }
    push @kids, $pid; close $l; return $pid;
}

# =====================================================================================================================
print "== 1. FTP helper: a passive data connection is admitted only because of the helper\n";
# csf: -t raw -A PREROUTING / OUTPUT -p tcp --dport 21 -j CT --helper ftp ; -m state --state RELATED -m helper --helper ftp -j ACCEPT
# (port 2121 here: the box runs a real FTP server on 21). A closed data port range stands in for csf's default DROP.
{
    my ( $CTL, $DATA ) = ( 2121, 40010 );          # 40010 = 156*256 + 74
    my @closed = ( "/sbin/iptables -A INPUT -i lo -p tcp --dport 40000:40099 -m state --state NEW -j DROP" );
    my @accept = ( "/sbin/iptables -A INPUT -i lo -m state --state RELATED -m helper --helper ftp -j ACCEPT" );
    my @assign = ( "/sbin/iptables -t raw -A PREROUTING -i lo -p tcp --dport $CTL -j CT --helper ftp",
                   "/sbin/iptables -t raw -A OUTPUT -o lo -p tcp --dport $CTL -j CT --helper ftp" );

    # a minimal passive-mode FTP server: 220 greeting, PASV opens the data port and answers 227
    my $srv = IO::Socket::IP->new( LocalAddr => '127.0.0.1', LocalPort => $CTL, Listen => 16, ReuseAddr => 1 ) or die "ftp listen: $!";
    my $data = IO::Socket::IP->new( LocalAddr => '127.0.0.1', LocalPort => $DATA, Listen => 16, ReuseAddr => 1 ) or die "data listen: $!";
    my $pid = fork; die unless defined $pid;
    if ( !$pid )
    {
        $SIG{TERM} = sub { POSIX::_exit( 0 ) };
        my $sel = IO::Select->new( $srv, $data ); my %ctl;
        while ( 1 )
        {
            for my $f ( $sel->can_read( 0.3 ) )
            {
                if    ( $f == $srv )  { my $c = $srv->accept or next; $c->autoflush( 1 ); print $c "220 ready\r\n"; $sel->add( $c ) }
                elsif ( $f == $data ) { my $c = $data->accept or next; print $c "data\r\n"; close $c }
                else { my $buf; my $r = sysread( $f, $buf, 1024 ); if ( !$r ) { $sel->remove( $f ); close $f } elsif ( $buf =~ /^PASV/i ) { print $f "227 Entering Passive Mode (127,0,0,1,156,74)\r\n" } }
            }
        }
    }
    push @kids, $pid; close $srv; close $data;
    sleep 0.3;

    my $session = sub
    {
        my $c = try_connect( '127.0.0.1', $CTL, undef, 2 ) or return ( undef, "control connection failed: $!" );
        my $greet = <$c>; print $c "PASV\r\n"; my $reply = <$c>;
        return ( undef, "bad PASV reply [" . ( $reply // '' ) . "]" ) unless $reply and $reply =~ /^227/;
        my $d = try_connect( '127.0.0.1', $DATA, undef, 1.5 );
        my $line = $d ? <$d> : undef;
        close $d if $d; close $c;
        return ( $d ? 1 : 0, $d ? 'connected' : "data connection: $!" );
    };

    load_rules( @closed );                                         # control: data range closed, NO helper
    my ( $r0, $why0 ) = $session->();
    ok( 'without the helper the passive data connection is blocked', defined $r0 && $r0 == 0, $why0 );

    load_rules( @assign, @accept, @closed );                       # csf's rules
    my ( $r1, $why1 ) = $session->();
    ok( 'with CT --helper + "ct helper ftp" RELATED accept the data connection is admitted', defined $r1 && $r1 == 1, $why1 );

    my ( $out ) = raw( 'list', 'table', 'ip', $T ); ( my $oneline = $out ) =~ s/\s+/ /g;
    ok( 'the kernel lists the helper object and the assignment', $oneline =~ /ct helper csf_ftp/ && $oneline =~ /ct helper set "csf_ftp"/, substr( $oneline, 0, 300 ) );

    # a direct connection to the data port (no FTP session) is still blocked: only the expectation opens it
    my $direct = try_connect( '127.0.0.1', $DATA, undef, 1 );
    ok( 'a direct connection to the data port, without a PASV exchange, is still blocked', !$direct );
    close $direct if $direct;
    kill 'TERM', $pid;
}

# =====================================================================================================================
print "== 2. PORTFLOOD 54501;tcp;4;10  ->  bucket of 3, refilling 24/minute, entries expire after 10 s\n";
{
    my $port = 54501;
    my $v4 = "/sbin/iptables";
    my @pf = ( "$v4 -N PORTFLOOD",
               "$v4 -A INPUT -i lo -p tcp --dport $port -m state --state NEW -m recent --set --name $port",
               "$v4 -A INPUT -i lo -p tcp --dport $port -m state --state NEW -m recent --update --seconds 10 --hitcount 4 --name $port -j PORTFLOOD",
               "$v4 -A PORTFLOOD -j DROP" );
    load_rules( @pf );
    accept_and_close_listener( '127.0.0.1', $port ); sleep 0.3;

    my $burst = sub { my ( $k ) = @_; my $ok = 0; for ( 1 .. $k ) { my $s = try_connect( '127.0.0.1', $port, undef, 0.4 ); if ( $s ) { $ok++; close $s } } return $ok };

    my $a = $burst->( 8 );
    ok( '8 rapid new connections: the first 3 are admitted, the 4th (the C-th hit) and later are dropped', $a == 3, "admitted=$a" );
    sleep 3;
    my $b = $burst->( 3 );
    ok( 'after 3 s the bucket has refilled by about one connection (24/minute)', $b >= 1 && $b <= 2, "admitted=$b" );
    sleep 11;
    my $c = $burst->( 8 );
    ok( 'after the 10 s window the entry has expired: a fresh bucket of 3', $c == 3, "admitted=$c" );

    my $other = try_connect( '127.0.0.1', $port, '127.0.0.2', 0.4 ); my $ok2 = $other ? 1 : 0; close $other if $other;
    ok( 'a different source address is not affected by the flooding one', $ok2 == 1 );
}

# =====================================================================================================================
print "== 3. PORTKNOCKING 54510;TCP;5;54511;54512;54513  (timeout 5 s)\n";
{
    my ( $port, @steps ) = ( 54510, 54511, 54512, 54513 );
    my $v4 = '/sbin/iptables'; my $N = '-m state --state NEW'; my $T_O = 5; my $name = "PK_$port";
    my @pk;
    for my $step ( 1 .. 3 )
    {
        my $dp = $steps[ $step - 1 ];
        if ( $step == 1 )
        {
            push @pk, "$v4 -A INPUT -i lo -p tcp --dport $dp $N -m recent --set --name ${name}_S$step", "$v4 -A INPUT -i lo -p tcp --dport $dp $N -j DROP";
        }
        else
        {
            my $p = $step - 1;
            push @pk, "$v4 -N ${name}_S${step}_IN", "$v4 -A ${name}_S${step}_IN -m recent --name ${name}_S$p --remove", "$v4 -A ${name}_S${step}_IN -m recent --name ${name}_S$step --set",
                      "$v4 -A ${name}_S${step}_IN -j DROP",
                      "$v4 -A INPUT -i lo -p tcp --dport $dp $N -m recent --rcheck --seconds $T_O --name ${name}_S$p -j ${name}_S${step}_IN";
        }
    }
    push @pk, "$v4 -A INPUT -i lo -p tcp --dport $port $N -m recent --rcheck --seconds $T_O --name ${name}_S3 -j ACCEPT",
              "$v4 -A INPUT -i lo -p tcp --dport $port $N -j DROP";           # stands in for csf's default policy
    my $fw = load_rules( @pk );
    accept_and_close_listener( '127.0.0.1', $port ); sleep 0.3;

    my $knock = sub { my ( $src, @ports ) = @_; for my $p ( @ports ) { my $s = try_connect( '127.0.0.1', $p, $src, 0.15 ); close $s if $s; sleep 0.05 } };
    my $door  = sub { my ( $src ) = @_; my $s = try_connect( '127.0.0.1', $port, $src, 0.4 ); my $o = $s ? 1 : 0; close $s if $s; return $o };

    ok( 'the port is closed to someone who has not knocked', $door->( '127.0.0.1' ) == 0 );
    $knock->( '127.0.0.1', @steps );
    ok( 'knocking 54511, 54512, 54513 in order opens the port for that source', $door->( '127.0.0.1' ) == 1 );
    ok( 'and not for another source address', $door->( '127.0.0.2' ) == 0 );

    $knock->( '127.0.0.3', reverse @steps );
    ok( 'the knocks in the wrong order do not open it', $door->( '127.0.0.3' ) == 0 );
    $knock->( '127.0.0.4', $steps[0], $steps[2] );
    ok( 'skipping the middle knock does not open it', $door->( '127.0.0.4' ) == 0 );
    $knock->( '127.0.0.5', $steps[0], $steps[1] );
    ok( 'an incomplete sequence does not open it', $door->( '127.0.0.5' ) == 0 );

    # state lives in recent lists: look at them, and at what save() makes of them
    my ( $lst ) = raw( 'list', 'table', 'ip', $T ); ( my $one = $lst ) =~ s/\s+/ /g;
    my @el = $one =~ /set (recent_\w+) \{[^}]*?elements = \{ ([^}]*) \}/g;
    print "      recent lists with entries: ", join( ' | ', map { s/\s+/ /gr } @el ), "\n";
    ok( 'the kernel holds entries for the sources that knocked', scalar( @el ) >= 2 );
    my @saved = $fw->save( 4 ); my $saved = join "\n", @saved;
    ok( 'save() drops the entries (a knock must not survive a restart)', $saved !~ /^\s*elements\s*=/m && $saved !~ /expires/, join( ' / ', grep { /elements|expires/ } @saved ) );
    ok( 'save() keeps the lists and their timeout', scalar( () = $saved =~ /set recent_PK_54510_S[123] \{/g ) == 3 && $saved =~ /timeout 5s/ );
    my @re = $fw->restore( 4, \@saved );
    ok( 'restore() of the saved text is accepted by the kernel', !@re, "@re" );
    ok( 'after the restore nobody is let in (the entries were not carried over)', $door->( '127.0.0.1' ) == 0 );

    $knock->( '127.0.0.6', @steps );
    ok( 'a new knock after the restore works again', $door->( '127.0.0.6' ) == 1 );
    sleep 6;
    ok( 'the opening expires after the 5 s timeout (--rcheck does not refresh it)', $door->( '127.0.0.6' ) == 0 );
}

# =====================================================================================================================
print "== 4. csf --trace: live add shows up in nft monitor trace, live remove stops it\n";
{
    my $port = 54520;
    load_rules( "/sbin/iptables -N PLACEHOLDER" );                  # an (almost) empty table for the live rules
    accept_and_close_listener( '127.0.0.1', $port ); sleep 0.3;

    my $fw = mkfw();                                                # live mode: no begin()
    my $add = '/sbin/iptables -t raw -I PREROUTING -i lo -p tcp --syn --source 127.0.0.1 -j TRACE';
    my $del = '/sbin/iptables -t raw -D PREROUTING -i lo -p tcp --syn --source 127.0.0.1 -j TRACE';

    my $trace = sub
    {
        my ( $file ) = ( File::Temp->new( UNLINK => 1 ) )->filename;
        my $pid = fork; die unless defined $pid;
        if ( !$pid ) { open STDOUT, '>', $file; open STDERR, '>&', \*STDOUT; exec $NFT, 'monitor', 'trace' }
        sleep 0.7;
        my $s = try_connect( '127.0.0.1', $port, undef, 1 ); close $s if $s;
        sleep 0.7; kill 'TERM', $pid; waitpid $pid, 0;
        open my $fh, '<', $file; my $txt = do { local $/; <$fh> } // ''; return $txt;
    };

    my @e = $fw->rule( 1, $add );
    ok( 'live add of the trace rule is accepted (raw base chain created in the same transaction)', !@e, "@e" );
    my $t1 = $trace->();
    my @mine = $t1 =~ /^trace id \S+ ip \Q$T\E RAW_PREROUTING/mg;
    ok( 'nft monitor trace reports the traced SYN passing through our raw chain', scalar( @mine ) >= 1, substr( $t1, 0, 400 ) );

    @e = $fw->rule( 1, $del );
    ok( 'live remove of the trace rule is accepted (found by its tag)', !@e, "@e" );
    my $t2 = $trace->();
    ok( 'after the remove nothing is traced any more', $t2 !~ /\Q$T\E RAW_PREROUTING/, substr( $t2, 0, 400 ) );
}

print "\nRESULT: ", $n - $fail, "/$n passed", ( $fail ? "  ($fail FAILED)" : '' ), "\n";
exit( $fail ? 1 : 0 );
