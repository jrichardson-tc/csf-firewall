#!/usr/bin/perl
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
#   @updated            02.12.2026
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
## no critic (ProhibitBarewordFileHandles, ProhibitExplicitReturnUndef, ProhibitMixedBooleanOperators, RequireBriefOpen)
# start main
use strict;
use IPC::Open3;

umask(0177);

our ($return, $fatal, $error);

$fatal = 0;
$error = 0;

#my @modules = ("ip_tables","ipt_state","ipt_multiport","iptable_filter","ipt_limit","ipt_LOG","ipt_REJECT","ipt_conntrack","ip_conntrack","ip_conntrack_ftp","iptable_mangle","ip_tables","xt_state","xt_multiport","iptable_filter","xt_limit","ipt_LOG","ipt_REJECT","ip_conntrack_ftp","iptable_mangle","xt_conntrack");
#push @modules,"ipt_owner";
#push @modules,"xt_owner";
#push @modules,"ipt_REDIRECT";
#push @modules,"iptable_nat";
#push @modules,"ipt_recent ip_list_tot=1000 ip_list_hash_size=0";
#foreach my $module (@modules) {&loadmodule($module)}

# #
#	Backend: with FIREWALL_BACKEND = "nft" csf uses nftables, so test that instead of iptables
# #

our ( $backend, $nft ) = ( 'iptables', '/usr/sbin/nft' );
if ( open( my $CONF, "<", "/etc/csf/csf.conf" ) )
{
	while ( my $line = <$CONF> )
	{
		if ( $line =~ /^FIREWALL_BACKEND\s*=\s*"([^"]*)"/ ) { $backend = lc $1 }
		if ( $line =~ /^NFT\s*=\s*"([^"]*)"/ )              { $nft     = $1 }
	}
	close( $CONF );
}

if ( $backend eq 'nft' ) { &testnft; exit }

print "Testing ip_tables/iptable_filter...";
$return = &testiptables("/sbin/iptables -I OUTPUT -p tcp --dport 9999 -j ACCEPT");
if ($return ne "") {
	print "FAILED [FATAL Error: $return] - Required for csf to function\n";
	$fatal++;
} else {
	print "OK\n";
	&testiptables("/sbin/iptables -D OUTPUT -p tcp --dport 9999 -j ACCEPT");
}

print "Testing ipt_LOG...";
$return = &testiptables("/sbin/iptables -I OUTPUT -p tcp --dport 9999 -j LOG");
if ($return ne "") {
	print "FAILED [FATAL Error: $return] - Required for csf to function\n";
	$fatal++;
} else {
	print "OK\n";
	&testiptables("/sbin/iptables -D OUTPUT -p tcp --dport 9999 -j LOG");
}

print "Testing ipt_multiport/xt_multiport...";
$return = &testiptables("/sbin/iptables -I OUTPUT -p tcp -m multiport --dports 9998,9999 -j LOG");
if ($return ne "") {
	print "FAILED [FATAL Error: $return] - Required for csf to function\n";
	$fatal++;
} else {
	print "OK\n";
	&testiptables("/sbin/iptables -D OUTPUT -p tcp -m multiport --dports 9998,9999 -j LOG");
}

print "Testing ipt_REJECT...";
$return = &testiptables("/sbin/iptables -I OUTPUT -p tcp --dport 9999 -j REJECT");
if ($return ne "") {
	print "FAILED [FATAL Error: $return] - Required for csf to function\n";
	$fatal++;
} else {
	print "OK\n";
	&testiptables("/sbin/iptables -D OUTPUT -p tcp --dport 9999 -j REJECT");
}

print "Testing ipt_state/xt_state...";
$return = &testiptables("/sbin/iptables -I OUTPUT -p tcp --dport 9999 -m state --state NEW -j LOG");
if ($return ne "") {
	print "FAILED [FATAL Error: $return] - Required for csf to function\n";
	$fatal++;
} else {
	print "OK\n";
	&testiptables("/sbin/iptables -D OUTPUT -p tcp --dport 9999 -m state --state NEW -j LOG");
}

print "Testing ipt_limit/xt_limit...";
$return = &testiptables("/sbin/iptables -I OUTPUT -p tcp --dport 9999 -m limit --limit 30/m --limit-burst 5 -j LOG");
if ($return ne "") {
	print "FAILED [FATAL Error: $return] - Required for csf to function\n";
	$fatal++;
} else {
	print "OK\n";
	&testiptables("/sbin/iptables -D OUTPUT -p tcp --dport 9999 -m limit --limit 30/m --limit-burst 5 -j LOG");
}

print "Testing ipt_recent...";
$return = &testiptables("/sbin/iptables -I OUTPUT -p tcp --dport 9999 -m recent --set");
if ($return ne "") {
	print "FAILED [Error: $return] - Required for PORTFLOOD and PORTKNOCKING features\n";
	$error++;
} else {
	print "OK\n";
	&testiptables("/sbin/iptables -D OUTPUT -p tcp --dport 9999 -m recent --set");
}

print "Testing xt_connlimit...";
$return = &testiptables("/sbin/iptables -I INPUT -p tcp --dport 9999 -m connlimit --connlimit-above 100 -j REJECT --reject-with tcp-reset");
if ($return ne "") {
	print "FAILED [Error: $return] - Required for CONNLIMIT feature\n";
	$error++;
} else {
	print "OK\n";
	&testiptables("/sbin/iptables -D  INPUT -p tcp --dport 9999 -m connlimit --connlimit-above 100 -j REJECT --reject-with tcp-reset");
}

print "Testing ipt_owner/xt_owner...";
$return = &testiptables("/sbin/iptables -I OUTPUT -p tcp --dport 9999 -m owner --uid-owner 0 -j LOG");
if ($return ne "") {
	print "FAILED [Error: $return] - Required for SMTP_BLOCK and UID/GID blocking features\n";
	$error++;
} else {
	print "OK\n";
	&testiptables("/sbin/iptables -D OUTPUT -p tcp --dport 9999 -m owner --uid-owner 0 -j LOG");
}

print "Testing iptable_nat/ipt_REDIRECT...";
$return = &testiptables("/sbin/iptables -t nat -I OUTPUT -p tcp --dport 9999 -j REDIRECT --to-ports 9900");
if ($return ne "") {
	print "FAILED [Error: $return] - Required for MESSENGER feature\n";
	$error++;
} else {
	print "OK\n";
	&testiptables("/sbin/iptables -t nat -D OUTPUT -p tcp --dport 9999 -j REDIRECT --to-ports 9900");
}

print "Testing iptable_nat/ipt_DNAT...";
$return = &testiptables("/sbin/iptables -t nat -I PREROUTING -p tcp --dport 9999 -j DNAT --to-destination 192.168.254.1");
if ($return ne "") {
	print "FAILED [Error: $return] - Required for csf.redirect feature\n";
	$error++;
} else {
	print "OK\n";
	&testiptables("/sbin/iptables -t nat -D PREROUTING -p tcp --dport 9999 -j DNAT --to-destination 192.168.254.1");
}

if ($fatal) {print "\nRESULT: csf will not function on this server due to FATAL errors from missing modules [$fatal]\n"}
elsif ($error) {print "\nRESULT: csf will function on this server but some features will not work due to some missing iptables modules [$error]\n"}
else {print "\nRESULT: csf should function on this server\n"}

sub testiptables {
	my $command = shift;
	my ($childin, $childout);
	my $cmdpid = open3($childin, $childout, $childout, $command);
	my @ipdata = <$childout>;
	waitpid ($cmdpid, 0);
	chomp @ipdata;
	return $ipdata[0];
}

sub loadmodule {
	my $module = shift;
	my @output;

	eval {
		local $SIG{__DIE__} = undef;
		local $SIG{'ALRM'} = sub {die};
		alarm(5);
		my ($childin, $childout);
		my $pid = open3($childin, $childout, $childout, "modprobe $module");
		@output = <$childout>;
		waitpid ($pid, 0);
		alarm(0);
	};
	alarm(0);

	return @output;
}

# #
#	nftables tests
#
#	Every test loads a few statements into a scratch table (never "csf"), so the
#	running firewall is not touched, then deletes that table. Rules only match
#	port 9999 / 9998 and the chains are empty of other rules, like the iptables tests.
# #

sub testnft {
	my $table = "csftest_$$";
	my $c     = "add table ip $table\n";

	print "csf firewall backend: nftables ($nft)\n\n";

	my @tests = (
		[ "nf_tables/filter", "FATAL", "Required for csf to function",
			"add chain ip $table t { type filter hook output priority 0; policy accept; }\nadd rule ip $table t tcp dport 9999 accept\n" ],
		[ "nft log", "FATAL", "Required for csf to function",
			"add chain ip $table t\nadd rule ip $table t tcp dport 9999 log prefix \"csftest \"\n" ],
		[ "nft multiport (anonymous set)", "FATAL", "Required for csf to function",
			"add chain ip $table t\nadd rule ip $table t tcp dport { 9998, 9999 } log\n" ],
		[ "nft reject", "FATAL", "Required for csf to function",
			"add chain ip $table t\nadd rule ip $table t tcp dport 9999 reject with tcp reset\n" ],
		[ "nft ct state", "FATAL", "Required for csf to function",
			"add chain ip $table t\nadd rule ip $table t tcp dport 9999 ct state new log\n" ],
		[ "nft limit", "FATAL", "Required for csf to function",
			"add chain ip $table t\nadd rule ip $table t tcp dport 9999 limit rate 30/minute burst 5 packets log\n" ],
		[ "nft ip6 table", "ERROR", "Required for the IPV6 firewall",
			"", "add table ip6 $table\nadd chain ip6 $table t\nadd rule ip6 $table t tcp dport 9999 log\ndelete table ip6 $table\n" ],
		[ "nft interval sets", "ERROR", "Required for LF_IPSET and the CC_* country filters",
			"add set ip $table s { type ipv4_addr; flags interval; }\nadd element ip $table s { 10.0.0.0/8 }\n" ],
		[ "nft dynamic timed sets (recent)", "ERROR", "Required for PORTFLOOD and PORTKNOCKING features",
			"add set ip $table s { type ipv4_addr; flags dynamic,timeout; timeout 60s; size 65535; }\nadd chain ip $table t\nadd rule ip $table t tcp dport 9999 update \@s { ip saddr }\n" ],
		[ "nft ct count (connlimit)", "ERROR", "Required for CONNLIMIT feature",
			"add set ip $table s { type ipv4_addr; flags dynamic; size 65535; }\nadd chain ip $table t\nadd rule ip $table t tcp dport 9999 add \@s { ip saddr ct count over 100 } reject with tcp reset\n" ],
		[ "nft meta skuid (owner)", "ERROR", "Required for SMTP_BLOCK and UID/GID blocking features",
			"add chain ip $table t { type filter hook output priority 0; policy accept; }\nadd rule ip $table t tcp dport 9999 meta skuid 0 log\n" ],
		[ "nft nat redirect", "ERROR", "Required for csf.redirect feature",
			"add chain ip $table t { type nat hook output priority -100; policy accept; }\nadd rule ip $table t tcp dport 9999 redirect to :9900\n" ],
		[ "nft nat dnat", "ERROR", "Required for csf.redirect feature",
			"add chain ip $table t { type nat hook prerouting priority -100; policy accept; }\nadd rule ip $table t tcp dport 9999 dnat to 192.168.254.1\n" ],
		[ "nft ct helper (ftp)", "ERROR", "Required for USE_FTPHELPER feature",
			"add ct helper ip $table csf_ftp { type \"ftp\" protocol tcp; }\nadd chain ip $table t { type filter hook prerouting priority -199; policy accept; }\nadd rule ip $table t tcp dport 9999 ct helper set \"csf_ftp\"\n" ],
	);

	foreach my $t ( @tests )
	{
		my ( $name, $severity, $needed, $body, $full ) = @$t;
		print "Testing $name...";
		$return = &testnftscript( $table, defined $full ? $full : $c . $body );

		if ( $return ne "" )
		{
			if ( $severity eq "FATAL" ) { print "FAILED [FATAL Error: $return] - $needed\n"; $fatal++ }
			else                        { print "FAILED [Error: $return] - $needed\n"; $error++ }
		}
		else { print "OK\n" }
	}

	if ($fatal) {print "\nRESULT: csf will not function on this server due to FATAL errors from missing nftables features [$fatal]\n"}
	elsif ($error) {print "\nRESULT: csf will function on this server but some features will not work due to missing nftables features [$error]\n"}
	else {print "\nRESULT: csf should function on this server\n"}
}

sub testnftscript {
	my ( $table, $script ) = @_;

	# start clean, and always remove the scratch table, even after an error
	&runnft( "delete table ip $table\n", 1 );
	my $return = &runnft( $script );
	&runnft( "delete table ip $table\n", 1 );
	return $return;
}

sub runnft {
	my ( $script, $quiet ) = @_;
	my ( $childin, $childout );
	my $cmdpid = open3( $childin, $childout, $childout, $nft, "-f", "-" );
	print $childin $script;
	close( $childin );
	my @data = <$childout>;
	waitpid ( $cmdpid, 0 );
	chomp @data;
	return $quiet ? "" : ( $? ? ( $data[0] // "nft exited with status " . ( $? >> 8 ) ) : "" );
}
