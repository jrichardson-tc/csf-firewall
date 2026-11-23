#!/usr/bin/perl
# #
#   csfpre/csfpost warning for iptables/ipset commands under FIREWALL_BACKEND = nft.
#   hook_iptables_warning() lives in src/csf.pl (a script, not a module), so the sub is cut out of the
#   source text and evaluated here against temporary hook files.
# #
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin qw($Bin);

our ( $warning, $fw );
{ package FakeFW; sub new { bless { n => $_[1] }, $_[0] } sub name { $_[0]{n} } }

sub slurp { open my $h, '<', $_[0] or return (); my @l = <$h>; chomp @l; return @l }

my $src = do { local $/; open my $h, '<', "$Bin/../src/csf.pl" or die "csf.pl: $!"; <$h> };
my ( $sub ) = $src =~ /(sub hook_iptables_warning \{.*?\n\}\n)/s or BAIL_OUT( 'hook_iptables_warning not found in csf.pl' );
eval $sub; BAIL_OUT( $@ ) if $@;

my $d = tempdir( CLEANUP => 1 );
mkdir "$d/pre.d"; mkdir "$d/post.d";
sub put { my ( $f, $t ) = @_; open my $o, '>', "$d/$f" or die; print $o $t; close $o }
sub run { my ( $backend, $file ) = @_; $warning = ''; $fw = FakeFW->new( $backend ); hook_iptables_warning( "$d/$file", $d ); return $warning }

put 'csfpre.sh',  "#!/bin/bash\n# iptables in a comment\n\n   # ipset in an indented comment\necho done\n";
is( run( 'nft', 'csfpre.sh' ), '', 'comment-only hook: no warning' );

put 'csfpre.sh', "#!/bin/bash\niptables -N X\n";
like( run( 'nft', 'csfpre.sh' ), qr/csfpre\.sh runs iptables\/ip6tables\/ipset on line 2\./, 'iptables command is reported with its line' );
is( run( 'iptables', 'csfpre.sh' ), '', 'iptables backend: never warns' );

put 'csfpost.sh', "#!/bin/bash\nipset list\n/sbin/ip6tables -L\necho ok; iptables-restore < x\nmyiptables-wrapper\necho \"iptables\"\n";
like( run( 'nft', 'csfpost.sh' ), qr/on lines 2,3,4\./, 'ipset, absolute path, and a command after ";" are reported; lookalikes are not' );

put 'csfpost.sh', "#!/bin/bash\necho nothing\n";
put 'post.d/10-x.sh', "#!/bin/bash\n/usr/sbin/iptables -A INPUT -j DROP\n";
like( run( 'nft', 'csfpost.sh' ), qr{post\.d/10-x\.sh runs iptables/ip6tables/ipset on line 2\.}, 'scripts in post.d are scanned' );
unlike( run( 'nft', 'csfpre.sh' ) . '', qr/post\.d/, 'pre hook does not scan post.d' );

done_testing;
