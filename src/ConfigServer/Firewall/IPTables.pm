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
#   @updated            11.18.2026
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

# #
#   ConfigServer::Firewall::IPTables
#
#   The original csf backend: iptables / ip6tables / ipset.
#
#   This is a behaviour-preserving extraction. Every command line, argument
#   order and stdin payload below is what csf.pl and lfd.pl used to build
#   inline. tests/Firewall.t pins them so a refactor cannot silently change
#   what reaches the kernel.
# #

package ConfigServer::Firewall::IPTables;

use strict;
use warnings;
use parent 'ConfigServer::Firewall::Base';

our $VERSION = '0.1.0';

sub name        { return 'iptables' }
sub label       { return 'iptables' }
sub implemented { return 1 }

# #
#   Helpers
# #

sub _wait
{
    my ( $self ) = @_;
    return defined $self->{config}{IPTABLESWAIT} ? $self->{config}{IPTABLESWAIT} : '';
}

# first output line starting with "ipset" is an ipset error, anything else is not
sub _ipset_err
{
    my ( $self, $out ) = @_;
    return ( defined $out->[0] and $out->[0] =~ /^ipset/ ) ? $out->[0] : '';
}

sub _ipset_family
{
    my ( $self, $set ) = @_;
    return $set =~ /_6/ ? 'inet6' : 'inet';
}

sub _ipset_create_line
{
    my ( $self, $set ) = @_;
    my $c = $self->{config};
    return "create -exist $set hash:net family " . $self->_ipset_family( $set ) . " hashsize $c->{LF_IPSET_HASHSIZE} maxelem $c->{LF_IPSET_MAXELEM}";
}

# #
#   Sets › ipset
# #

sub set_available
{
    my ( $self ) = @_;
    return -x $self->{config}{IPSET} ? 1 : 0;
}

sub set_create
{
    my ( $self, $set ) = @_;
    my $c = $self->{config};

    my ( $out ) = $self->_run( undef, $c->{IPSET}, 'create', '-exist', $set, 'hash:net', 'family', $self->_ipset_family( $set ), 'hashsize', $c->{LF_IPSET_HASHSIZE}, 'maxelem', $c->{LF_IPSET_MAXELEM} );
    return $self->_ipset_err( $out );
}

# #
#   Sets › Load
#
#   Feed ipset-restore dialect lines to `ipset restore`. With create_set, a
#   `create -exist` line for that set is sent first (what lfd does when it
#   builds a replacement set in one go).
# #

sub set_load
{
    my ( $self, $lines, %opt ) = @_;

    my $payload = '';
    $payload .= $self->_ipset_create_line( $opt{create_set} ) . "\n" if defined $opt{create_set};
    $payload .= join( "\n", @{ $lines } ) . "\n";

    my ( $out ) = $self->_run( $payload, $self->{config}{IPSET}, 'restore' );
    return $self->_ipset_err( $out );
}

sub set_add
{
    my ( $self, $set, $ip ) = @_;

    my ( $out ) = $self->_run( undef, $self->{config}{IPSET}, 'add', '-exist', $set, $ip );
    return $self->_ipset_err( $out );
}

sub set_del
{
    my ( $self, $set, $ip ) = @_;

    my ( $out ) = $self->_run( undef, $self->{config}{IPSET}, 'del', $set, $ip );
    return $self->_ipset_err( $out );
}

# #
#   Sets › Swap
#
#   Atomically swap $from and $to, then flush and destroy what is now the old
#   set. Each step reports separately because lfd logs them separately.
# #

sub set_swap
{
    my ( $self, $from, $to ) = @_;
    my $ipset = $self->{config}{IPSET};

    my ( $swap )    = $self->_run( undef, $ipset, 'swap', $from, $to );
    my ( $flush )   = $self->_run( undef, $ipset, 'flush', $from );
    my ( $destroy ) = $self->_run( undef, $ipset, 'destroy', $from );

    return ( $self->_ipset_err( $swap ), $self->_ipset_err( $flush ), $self->_ipset_err( $destroy ) );
}

sub set_flush
{
    my ( $self, $set ) = @_;

    my ( $out ) = $self->_run( undef, $self->{config}{IPSET}, 'flush', $set );
    return $self->_ipset_err( $out );
}

sub set_save
{
    my ( $self ) = @_;

    my ( $out ) = $self->_run( undef, $self->{config}{IPSET}, 'save' );
    return @{ $out };
}

# #
#   Batched rule load › iptables-restore
#
#   @param      int         $family     4 | 6
#   @param      string      $table      filter | nat | ...
#   @param      arrayref    $lines      rules in iptables-restore syntax (no table header / COMMIT)
#   @returns    list                    raw tool output, legacy warning removed
# #

sub restore_batch
{
    my ( $self, $family, $table, $lines ) = @_;
    my $c = $self->{config};

    my $bin = $family == 6 ? $c->{IP6TABLES_RESTORE} : $c->{IPTABLES_RESTORE};
    my ( $out ) = $self->_run( "*$table\n" . join( "\n", @{ $lines } ) . "\nCOMMIT\n", $bin . ' ' . $self->_wait . ' -n' );

    $self->_strip_legacy( $out );
    return @{ $out };
}

# #
#   Persistence › iptables-save / iptables-restore
# #

sub can_save
{
    my ( $self, $family ) = @_;
    my $c = $self->{config};

    return -x ( $family == 6 ? $c->{IP6TABLES_SAVE} : $c->{IPTABLES_SAVE} ) ? 1 : 0;
}

sub save
{
    my ( $self, $family ) = @_;
    my $c = $self->{config};

    my ( $out ) = $self->_run( undef, $family == 6 ? $c->{IP6TABLES_SAVE} : $c->{IPTABLES_SAVE} );
    $self->_strip_legacy( $out );
    return @{ $out };
}

sub restore
{
    my ( $self, $family, $lines ) = @_;
    my $c = $self->{config};

    my ( $out ) = $self->_run( join( "\n", @{ $lines } ) . "\n", $family == 6 ? $c->{IP6TABLES_RESTORE} : $c->{IPTABLES_RESTORE} );
    return @{ $out };
}

# #
#   Liveness
#
#   lfd runs loaded_cmd() through its own command wrapper (which honours
#   the csf restart lock), then asks loaded_state() what the output means.
# #

sub loaded_cmd
{
    my ( $self ) = @_;
    return "$self->{config}{IPTABLES} " . $self->_wait . " -L LOCALINPUT -n";
}

sub loaded_state
{
    my ( $self, @out ) = @_;

    $self->_strip_legacy( \@out );

    return 'locked'     if defined $out[0] and $out[0] =~ /xtables lock/;
    return 'loaded'     if defined $out[0] and $out[0] =~ /^Chain LOCALINPUT/;
    return 'missing';
}

# #
#   Rule execution
#
#   For this backend csf.pl / lfd.pl keep executing rule strings through their
#   own wrappers (retry, WAITLOCK, error reporting), so this is a plain,
#   serialised fall-back and is not on the normal path.
# #

sub rule
{
    my ( $self, $line, $command ) = @_;

    $self->lock;
    my ( $out ) = $self->_run( undef, $command );
    $self->unlock;

    $self->_strip_legacy( $out );
    return @{ $out };
}

1;
