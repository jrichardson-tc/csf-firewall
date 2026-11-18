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
#   ConfigServer::Firewall
#
#   Firewall backend factory.
#
#   csf and lfd talk to the kernel packet filter through a backend object
#   instead of calling iptables / ipset directly. The backend is chosen with
#   the FIREWALL_BACKEND option in csf.conf:
#
#       iptables        ConfigServer::Firewall::IPTables    (default)
#       nft             ConfigServer::Firewall::NFT         (nftables, in development)
#
#   USAGE:
#       use ConfigServer::Firewall;
#       my $fw = ConfigServer::Firewall->new( \%config );
#
#       See ConfigServer::Firewall::Base for the full backend interface.
#
#   This module deliberately does NOT load ConfigServer::Config: the caller
#   passes in the already-loaded %config hash. That keeps the module cheap to
#   load and lets it be unit-tested without /etc/csf/csf.conf.
# #

package ConfigServer::Firewall;

use strict;
use warnings;
use Carp qw( croak );

our $VERSION = '0.1.0';

my %BACKENDS =
(
    iptables    => 'ConfigServer::Firewall::IPTables',
    nft         => 'ConfigServer::Firewall::NFT',
);

# #
#   Alias › Accepted spellings → canonical backend name
# #

my %ALIASES =
(
    nftables    => 'nft',
);

# #
#   Backends
#
#   @returns    List of canonical backend names
# #

sub backends
{
    return sort keys %BACKENDS;
}

# #
#   Normalize
#
#   Convert the FIREWALL_BACKEND config value to a canonical backend name.
#   An empty / undefined value means "iptables" so that csf.conf files from
#   before this option existed keep working unchanged.
#
#   @param      string      $value      raw config value
#   @returns    string|undef            canonical name, or undef if not a known backend
# #

sub normalize
{
    my ( $class, $value ) = @_;

    $value = '' unless defined $value;
    $value = lc $value;
    $value =~ s/\s+//g;

    return 'iptables' if $value eq '';

    $value = $ALIASES{ $value } if exists $ALIASES{ $value };

    return exists $BACKENDS{ $value } ? $value : undef;
}

# #
#   New
#
#   @param      hashref     $config     the loaded csf config (%config)
#   @param      hash        %opt        passed through to the backend (e.g. runner => sub {...} for tests)
#   @returns    object                  ConfigServer::Firewall::Base subclass
# #

sub new
{
    my ( $class, $config, %opt ) = @_;

    croak "ConfigServer::Firewall->new requires a config hashref" unless ref $config eq 'HASH';

    my $name = $class->normalize( $config->{FIREWALL_BACKEND} );
    croak "*Error* Invalid FIREWALL_BACKEND [$config->{FIREWALL_BACKEND}] in /etc/csf/csf.conf, must be one of: " . join( ', ', $class->backends )
        unless defined $name;

    my $impl = $BACKENDS{ $name };
    ( my $file = $impl ) =~ s{::}{/}g;

    require "$file.pm";

    return $impl->new( $config, %opt );
}

1;
