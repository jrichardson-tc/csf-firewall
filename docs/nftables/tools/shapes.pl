use strict; use warnings;
my %seen;
for my $f (@ARGV) {
  open my $fh,'<',$f or die; my $n=0;
  while(<$fh>){ $n++;
    next unless /\$config\{IP6?TABLES\}|\$ipt\b/;
    next if /^\s*#/;
    while (/"((?:[^"\\]|\\.)*\$config\{IP6?TABLES\}(?:[^"\\]|\\.)*)"/g) {
      my $s=$1;
      $s =~ s/\$config\{IP6TABLES\}/IPT6/g; $s =~ s/\$config\{IPTABLES\}/IPT/g;
      $s =~ s/\$config\{IPTABLESWAIT\}\s*//g; $s =~ s/\$verbose\s*//g;
      $s =~ s/\$\{?[A-Za-z_][\w]*\}?(?:\{[^}]*\})?/\$V/g;
      $s =~ s/\s+/ /g;
      $seen{"$s"}{"$f:$n"}=1;
    }
  }
}
for my $s (sort keys %seen){ my @l=sort keys %{$seen{$s}}; printf "%3d  %s   [%s%s]\n", scalar(@l),$s,$l[0], @l>1?",...":"" }
