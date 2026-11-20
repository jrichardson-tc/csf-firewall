# Scenario for lfd's nft path. The three double-at tokens below are filled in by lfdsubs.pl.
package T;
use strict; no warnings;
use lib '@@SRCDIR@@';
use IPC::Open3;
our (%config, @ipset, @faststart4, @faststart4nat, @faststart6, @faststart6nat, @faststartipset, $fw, @LOG, $faststart, $masterpid);
use constant IPTABLES_ARGS_MAX => 128;
use constant IPTABLES_ARGS_EACH_LEN_MAX => 4096;
sub logfile { push @LOG, join('|', @_) }
sub fastvps { return 0 }
sub iptableslock { push @LOG, "lock:$_[0]" }
sub csflock { return 0 }
sub shutdown { push @LOG, "shutdown:@_"; exit 1 }
sub checkvps { return 0 }

@@SUBS@@

%config = ( DEBUG => 0, VPS => 0, IPTABLESWAIT => '', FIREWALL_BACKEND => 'nft', IPV6 => 1,
  NFT => '@@FAKEBIN@@/nft', IPTABLES => '/sbin/iptables', IP6TABLES => '/sbin/ip6tables' );
require ConfigServer::Firewall;
$fw = ConfigServer::Firewall->new(\%config);
$masterpid = $$;
my ($I, $I6) = ('/sbin/iptables', '/sbin/ip6tables');

# string form, argv form (log prefix containing spaces), ip6 delete, a command nft cannot express
&iptablescmd(__LINE__, "$I --wait -I DENYIN -s 1.2.3.4 -j DROP");
&iptablescmd(__LINE__, [$I, '--wait', '-A', 'PORTFLOOD', '-j', 'LOG', '--log-prefix', 'Firewall: *Port Flood* ']);
&iptablescmd(__LINE__, "$I6 --wait -D DENYIN -s 2001:db8::1 -j DROP");
&iptablescmd(__LINE__, "$I --wait -A X -m recent --set --name s -j DROP");
&iptablescmd(__LINE__, "$I --wait -A X -m set --match-set s src -j DROP");
# sets: what lfd does for blocklists / country lists (build a new set, swap it in) and for single ips
&ipsetcreate('chain_DENY'); &ipsetcreate('bl_6_X');
@ipset = ("add new_FOO 1.1.1.0/24\n", "add new_FOO 1.1.1.77\n", "add new_FOO 2.2.2.0/24\n"); &ipsetrestore('new_FOO');
&ipsetswap('new_FOO', 'bl_FOO');
&ipsetadd('chain_DENY', '1.2.3.4'); &ipsetdel('chain_DENY', '1.2.3.4'); &ipsetflush('chain_DENY');
# lfd's generic wrapper: string form and list form
&syscommand(__LINE__, "$I --wait -I CC_ALLOWF -i eth0 -m state --state ESTABLISHED -j ACCEPT");
&syscommand(__LINE__, $I, '-F', 'NEWCC_DENY');
# FASTSTART: queued while $faststart is set, then ONE atomic load per queue on flush
$faststart = 1;
&iptablescmd(__LINE__, "$I --wait -A NEWBL -s 5.5.5.5 -j DROP");
&iptablescmd(__LINE__, "$I --wait -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-ports 8080");
&iptablescmd(__LINE__, "$I6 --wait -A NEWBL -s 2001:db8::5 -j DROP");
&faststart('Blocklist [TEST]');
print "$_\n" for @LOG;
1;
