# usage: perl lfdsubs.pl <lfd.pl> <old|new|nft> <srcdir> <fakebin> <outfile.pl>
#   old / new : iptables backend before / after the refactor (ipset* + faststart subs)
#   nft       : nftables backend (iptablescmd, syscommand, faststart, ipset* -> native sets), from lfd-nft.tmpl.pl
# Extracts the firewall-facing subs from an lfd.pl and writes a standalone scenario script.
use strict; use warnings;
my ($lfd, $mode, $srcdir, $fakebin, $outfile) = @ARGV;
open my $fh, '<', $lfd or die; my $text = do { local $/; <$fh> }; close $fh;
my $subs = '';
my @want = $mode eq 'nft' ? qw(iptablescmd syscommand faststart ipsetcreate ipsetrestore ipsetswap ipsetadd ipsetdel ipsetflush) : qw(ipsetcreate ipsetrestore ipsetswap ipsetadd ipsetdel ipsetflush faststart);
for my $n (@want) {
  $text =~ /^(sub $n\b.*?^\})/ms or die "cannot extract $n from $lfd";
  $subs .= "$1\n\n";
}
if ($mode eq 'nft') {
  require File::Basename;
  my $tmpl = do { local $/; open my $t, '<', File::Basename::dirname($0) . '/lfd-nft.tmpl.pl' or die "template: $!"; <$t> };
  $tmpl =~ s/\@\@SRCDIR\@\@/$srcdir/g; $tmpl =~ s/\@\@FAKEBIN\@\@/$fakebin/g; $tmpl =~ s/\@\@SUBS\@\@/$subs/;
  open my $o, '>', $outfile or die; print $o $tmpl; close $o;
  exit 0;
}
my $setup = $mode eq 'new'
  ? qq{require ConfigServer::Firewall; \$fw = ConfigServer::Firewall->new(\\%config);}
  : q{# old code calls the tools directly};
open my $out, '>', $outfile or die;
print $out <<"PERL";
package T;
use strict; no warnings;
use lib '$srcdir';
use IPC::Open3;
our (\%config, \@ipset, \@faststartipset, \@faststart4, \@faststart4nat, \@faststart6, \@faststart6nat, \$faststart, \$fw, \@LOG);
sub logfile { push \@LOG, join('|', \@_) }
sub fastvps { return 0 }
sub iptableslock { push \@LOG, "lock:\$_[0]" }
$subs
\%config = ( DEBUG => 1, VPS => 0, LF_IPSET_HASHSIZE => 1024, LF_IPSET_MAXELEM => 65536, IPTABLESWAIT => '',
  IPSET => '$fakebin/ipset', IPTABLES => '$fakebin/iptables', IP6TABLES => '$fakebin/ip6tables',
  IPTABLES_RESTORE => '$fakebin/iptables-restore', IP6TABLES_RESTORE => '$fakebin/ip6tables-restore',
  IPTABLES_SAVE => '$fakebin/iptables-save', IP6TABLES_SAVE => '$fakebin/ip6tables-save' );
$setup

&ipsetcreate('chain_DENY'); &ipsetcreate('bl_6_X');
\@ipset = ("add new_FOO 1.1.1.0/24\\n","add new_FOO 2.2.2.0/24\\n"); &ipsetrestore('new_FOO');
\@ipset = ("add new_6_CXS_X 2001:db8::/32"); &ipsetrestore('new_6_CXS_X');
&ipsetswap('new_FOO','FOO'); &ipsetswap('new_CXS_A','CXS_A'); &ipsetswap('new_6_CXS_A','CXS_A_6');
for my \$p (['chain_NEWDENY','1.2.3.4'],['chain_6_NEWDENY','2001:db8::1'],['bl_NEWX','1.1.1.1'],['GDENYIN','5.5.5.5'],['ALLOWOUT','6.6.6.6'],['','x'],['s','']) { &ipsetadd(\@\$p) }
\$faststart = 1; &ipsetadd('chain_NEWDENY','9.9.9.9'); &ipsetadd('GALLOWIN','8.8.8.8'); \$faststart = 0;
for my \$p (['chain_NEWDENY','1.2.3.4'],['bl_6_NEWX','::2'],['ALLOWIN','7.7.7.7'],['','x']) { &ipsetdel(\@\$p) }
&ipsetflush('chain_DENY');
\@faststart4 = ('-A INPUT -j ACCEPT','-A INPUT -j DROP'); \@faststart4nat = ('-A PREROUTING -j X','-A PREROUTING -j Y');
\@faststart6 = ('-A INPUT -j ACCEPT6','-A INPUT -j DROP6'); \@faststart6nat = ('-A PREROUTING -j X6','-A PREROUTING -j Y6');
\@faststartipset = ('add -exist s 1.1.1.1','add -exist s 2.2.2.2');
&faststart('Blocklist [CXS_FOO]');
\@faststart4 = ('-A INPUT -j ACCEPT','-A INPUT -j DROP'); \@faststartipset = ('add -exist s 3.3.3.3');
&faststart('csf.deny');
print "\$_\\n" for \@LOG;
1;
PERL
close $out;
