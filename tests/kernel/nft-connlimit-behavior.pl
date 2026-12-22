#!/usr/bin/perl
# Real-traffic test of the connlimit translation, on a test box, as root.
#
#   CSF_LIB=/path/to/lib perl nft-connlimit-behavior.pl
#
# What it does: builds the production CONNLIMIT rules with the real backend, but in a scratch table
# (csftest_cl), then opens real TCP connections over loopback and checks which ones are refused.
#
# Blast radius: the table has ONE hooked chain (input, policy accept) whose only rules match
# `iif lo` + tcp dport 54321/54322. Nothing else on the machine matches them. Every other chain is
# made inert (hooks stripped). The table is deleted on exit, also on die/Ctrl-C.
#
# Checks: a limit of N admits N concurrent connections and refuses the next; closing connections
# frees slots (it is concurrent, not cumulative); the count is per source address; two rules do not
# share a counter; IPv6 behaves the same; idle counter entries are cleaned up by the kernel.
use strict; use warnings;
BEGIN { unshift @INC, $ENV{CSF_LIB} || "/usr/local/csf/lib" }
use ConfigServer::Firewall;
use IPC::Open3; use Symbol 'gensym'; use File::Temp qw(tempfile);
use Socket; use IO::Socket::INET; use IO::Socket::IP;
use IO::Select;
use Time::HiRes qw(sleep time);

my $NFT = '/usr/sbin/nft';
my $T   = 'csftest_cl';
my ( $PORT_A, $LIM_A ) = ( 54321, 2 );
my ( $PORT_B, $LIM_B ) = ( 54322, 4 );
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
        # keep the INPUT hook only; OUTPUT/FORWARD become inert regular chains
        $scr =~ s{type \w+ hook (?:output|forward) priority [^;]+;\s*(?:policy \w+;)?}{}g;
        my @hooks = $scr =~ /\bhook (\w+)/g;
        die "SAFETY: unexpected hooks [@hooks]" if grep { $_ ne 'input' } @hooks;
        die "SAFETY: foreign table" if grep { $_ ne $T } $scr =~ /\b(?:table|set|chain)\s+(?:ip6?|inet)\s+(\S+)/g;
        # the only rules allowed in INPUT must be limited to loopback and the two test ports
        for my $line ( split /\n/, $scr )
        {
            next unless $line =~ /add \@connlimit_/;
            die "SAFETY: unscoped connlimit rule: $line" unless $line =~ /iifname "lo"/ and $line =~ /dport (?:$PORT_A|$PORT_B)\b/;
        }
    }
    die "SAFETY: ruleset in argv" if grep { /^ruleset$/ } @a;
    my ( $fh, $file );
    if ( defined $scr ) { ( $fh, $file ) = tempfile( UNLINK => 1 ); print $fh $scr; close $fh; for ( @a ) { $_ = $file if $_ eq '-' } }
    my $err = gensym; my $pid = open3( my $w, my $r, $err, @a ); close $w;
    my @o = <$r>; my @e = <$err>; waitpid $pid, 0; chomp for @o, @e;
    return ( [ @o, @e ], $? >> 8 );
}

sub ok($$;$) { my ( $name, $cond, $detail ) = @_; $n++; if ( $cond ) { print "PASS  $name\n" } else { $fail++; print "FAIL  $name\n"; print "      $detail\n" if defined $detail } }

sub cleanup
{
    kill 'TERM', @kids if @kids; @kids = ();
    raw( 'delete', 'table', 'ip', $T ); raw( 'delete', 'table', 'ip6', $T );
}
END { my $rc = $?; cleanup(); my ( $t ) = raw( 'list', 'tables' ); print "CLEANUP: csftest_cl tables left: ", ( $t =~ /\Q$T\E/ ? "YES" : "none" ), "\n"; $? = $rc }
$SIG{INT} = $SIG{TERM} = sub { exit 2 };

{ my ( $t ) = raw( 'list', 'tables' ); die "table $T already exists" if $t =~ /\Q$T\E/ }

# -- 1. build the production rules through the real backend ---------------------------------------
my $fw = ConfigServer::Firewall->new( { FIREWALL_BACKEND => 'nft', NFT => $NFT, IPTABLES => '/sbin/iptables', IP6TABLES => '/sbin/ip6tables', IPV6 => 1 }, runner => \&runner );
$fw->begin;
for my $bin ( '/sbin/iptables', '/sbin/ip6tables' )
{
    $fw->rule( 1, "$bin -N CONNLIMIT" );
    $fw->rule( 1, "$bin -A INPUT -i lo -p tcp --syn --dport $PORT_A -m connlimit --connlimit-above $LIM_A -j CONNLIMIT" );
    $fw->rule( 1, "$bin -A INPUT -i lo -p tcp --syn --dport $PORT_B -m connlimit --connlimit-above $LIM_B -j CONNLIMIT" );
    $fw->rule( 1, "$bin -A CONNLIMIT -p tcp -j REJECT --reject-with tcp-reset" );
}
my @err = $fw->commit;
ok( 'ruleset with hooked INPUT + connlimit loads', !@err, "@err" );
die "cannot continue\n" if @err;

# -- helpers: listeners (hold connections open) and clients ------------------------------------------
sub listener
{
    my ( $addr, $port ) = @_;
    my $l = IO::Socket::IP->new( LocalAddr => $addr, LocalPort => $port, Listen => 128, ReuseAddr => 1, Proto => 'tcp' ) or die "listen $addr:$port: $!";
    my $pid = fork; die unless defined $pid;
    if ( !$pid )
    {
        # hold each connection open until the CLIENT closes it, then close our side too:
        # a connection that is only half closed is still a live connection to conntrack (and to connlimit)
        my $sel = IO::Select->new( $l );
        while ( 1 )
        {
            foreach my $fh ( $sel->can_read( 0.5 ) )
            {
                if ( $fh == $l ) { my $c = $l->accept or next; $sel->add( $c ); next }
                my $buf; my $r = sysread( $fh, $buf, 4096 );
                if ( !$r ) { $sel->remove( $fh ); close $fh }
            }
        }
    }
    push @kids, $pid; close $l; return $pid;
}
sub conn   # returns socket or undef + error
{
    my ( $src, $dst, $port ) = @_;
    my $s = IO::Socket::IP->new( LocalAddr => $src, PeerAddr => $dst, PeerPort => $port, Proto => 'tcp', Timeout => 2 );
    return $s ? ( $s, '' ) : ( undef, "$!" );
}
# did the connection really get established? (a rejected SYN gives ECONNRESET/ECONNREFUSED right away)
sub open_n { my ( $src, $dst, $port, $count ) = @_; my ( @ok, @bad ); for ( 1 .. $count ) { my ( $s, $e ) = conn( $src, $dst, $port ); if ( $s ) { push @ok, $s } else { push @bad, $e } } return ( \@ok, \@bad ) }

listener( '127.0.0.1', $PORT_A ); listener( '127.0.0.1', $PORT_B );
listener( '::1', $PORT_A );       listener( '::1', $PORT_B );
sleep 0.3;

# -- 2. the limit ----------------------------------------------------------------------------------------
print "== limit $LIM_A on port $PORT_A, v4, source 127.0.0.1\n";
my ( $ok, $bad ) = open_n( '127.0.0.1', '127.0.0.1', $PORT_A, $LIM_A + 3 );
ok( "first $LIM_A connections are admitted", @$ok == $LIM_A, "admitted=" . @$ok . " refused=" . @$bad . " [@$bad]" );
ok( "the next ones are refused (tcp reset)", @$bad == 3, "admitted=" . @$ok . " refused=" . @$bad );
print "      refusal text: $bad->[0]\n" if @$bad;

print "== slots are freed when connections close (concurrent, not cumulative)\n";
# A fresh source with no refused attempts behind it. Over loopback, conntrack confirms a connection on the
# way out (OUTPUT/POSTROUTING), before INPUT refuses it, so a refused attempt leaves a SYN_SENT entry. On
# AlmaLinux 9's 5.14 kernel that entry still counts against the limit until it expires (120 s); on 6.12 it
# does not. A remote client's refused SYN is never confirmed, so it counts on neither (checked on 5.14 with
# a client in its own network namespace). So this check must not follow refusals from the same source.
my ( $okf ) = open_n( '127.0.0.61', '127.0.0.1', $PORT_A, $LIM_A );
ok( "a fresh source gets its $LIM_A connections", @$okf == $LIM_A, "admitted=" . @$okf );
close $_ for splice @$okf, 0, 1;     # free one slot
sleep 1;
my ( $ok2, $bad2 ) = open_n( '127.0.0.61', '127.0.0.1', $PORT_A, 2 );
ok( 'one freed slot admits exactly one more', @$ok2 == 1 && @$bad2 == 1, "admitted=" . @$ok2 . " refused=" . @$bad2 );
push @$ok, @$okf, @$ok2;

print "== per source address\n";
my ( $ok3, $bad3 ) = open_n( '127.0.0.2', '127.0.0.1', $PORT_A, $LIM_A + 1 );
ok( 'another source address has its own full allowance', @$ok3 == $LIM_A && @$bad3 == 1, "admitted=" . @$ok3 . " refused=" . @$bad3 );

print "== per rule (port $PORT_B has limit $LIM_B, independent of port $PORT_A)\n";
my ( $ok4, $bad4 ) = open_n( '127.0.0.1', '127.0.0.1', $PORT_B, $LIM_B + 2 );
ok( "port $PORT_B admits $LIM_B although port $PORT_A is full for the same source", @$ok4 == $LIM_B && @$bad4 == 2, "admitted=" . @$ok4 . " refused=" . @$bad4 );

print "== IPv6\n";
my ( $ok6, $bad6 ) = open_n( '::1', '::1', $PORT_A, $LIM_A + 2 );
ok( "v6: $LIM_A admitted, rest refused", @$ok6 == $LIM_A && @$bad6 == 2, "admitted=" . @$ok6 . " refused=" . @$bad6 . " [@$bad6]" );

print "== counters visible in the kernel\n";
my ( $lst ) = raw( 'list', 'table', 'ip', $T ); ( my $one = $lst ) =~ s/\s+/ /g;
my @el = $lst =~ /elements = \{([^}]*)\}/g; print "      v4 counter set elements: ", join( ' | ', map { s/\s+/ /gr } @el ), "\n";
ok( 'the counter set has an entry for the sources in use', scalar( @el ) >= 1 );

# -- 2b. saving a ruleset that has live counters (csf --initdown) ---------------------------------------
print "== save()/restore() with live counters in the sets\n";
my @saved = $fw->save( 4 );
my $saved = join "\n", @saved;
ok( 'save() returned the table', $saved =~ /set connlimit_\w+ \{/ );
ok( 'saved text has no live counter entries', $saved !~ /\d+\.\d+\.\d+\.\d+ ct count over/ && $saved !~ /^\s*elements\s*=/m, join( ' / ', grep { /elements|ct count over \d+ ?[,}]/ } @saved ) );
ok( 'saved text still has the rules that use the counters', $saved =~ /add \@connlimit_\w+ \{ ip saddr ct count over $LIM_A \}/ );
my @re = $fw->restore( 4, \@saved );
ok( 'restore() of the saved text is accepted by the kernel', !@re, "@re" );
# and the rule still works after the restore (counters start empty, as after a reboot)
my ( $rs ) = raw( 'list', 'table', 'ip', $T );
ok( 'restored table has the counter set and its rule', $rs =~ /set connlimit_\w+/ && $rs =~ /ct count over $LIM_A/ );
for my $s ( @$ok, @$ok3, @$ok4 ) { close $s }          # fresh start: free everything, then check the limit still bites
@$ok = @$ok3 = @$ok4 = (); sleep 2;
my ( $okr, $badr ) = open_n( '127.0.0.1', '127.0.0.1', $PORT_A, $LIM_A + 2 );
ok( 'after restore the limit is enforced again', @$okr == $LIM_A && @$badr == 2, 'admitted=' . @$okr . ' refused=' . @$badr );
# what happens with the UNfiltered listing (is the filter really needed?) - informational only
my ( $raw_listing ) = raw( 'list', 'table', 'ip', $T );
my @rawre = $fw->restore( 4, [ split /\n/, $raw_listing ] );
print "      INFO unfiltered listing restore: ", ( @rawre ? "REJECTED by the kernel: " . substr( join( ' ', @rawre ), 0, 120 ) : 'accepted' ), "\n";
close $_ for @$okr; @$okr = (); sleep 1;

# -- 3. cleanup of idle counters -------------------------------------------------------------------------
print "== idle counter cleanup\n";
for my $s ( @$ok, @$ok3, @$ok4, @$ok6 ) { close $s if $s }
@$ok = @$ok3 = @$ok4 = @$ok6 = ();
# many distinct sources, each opens and closes one connection
for my $i ( 3 .. 60 ) { my ( $s ) = conn( "127.0.0.$i", '127.0.0.1', $PORT_A ); close $s if $s }
sleep 3;
my ( $after ) = raw( 'list', 'table', 'ip', $T );
my @src = $after =~ /(\d+\.\d+\.\d+\.\d+)\s+ct count/g;
print "      entries still present after everything closed: " . scalar( @src ) . "\n";
ok( 'idle entries do not accumulate forever (<= 5 left after 3 s)', @src <= 5, 'left=' . scalar( @src ) . ' (if this fails the sets can fill up at 65535 sources: needs a gc/timeout strategy)' );

# -- 4. a refused connection is allowed again once the others close --------------------------------------
my ( $s1 ) = conn( '127.0.0.1', '127.0.0.1', $PORT_A ); my ( $s2 ) = conn( '127.0.0.1', '127.0.0.1', $PORT_A ); my ( $s3, $e3 ) = conn( '127.0.0.1', '127.0.0.1', $PORT_A );
ok( 'after everything was closed the full allowance is back', $s1 && $s2 && !$s3, 'third=' . ( $s3 ? 'admitted' : "refused ($e3)" ) );
close $_ for grep { $_ } $s1, $s2, $s3;

print "\nRESULT: ", $n - $fail, "/$n passed", ( $fail ? "  ($fail FAILED)" : '' ), "\n";
exit( $fail ? 1 : 0 );
