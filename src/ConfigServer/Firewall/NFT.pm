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
#   ConfigServer::Firewall::NFT
#
#   nftables backend. PHASE 1 SKELETON: the interface exists and the module
#   loads, but implemented() is false, so csf refuses to start the firewall
#   with it. Nothing in this file touches the kernel yet.
#
#   Roadmap (see docs/nftables/00-grammar-inventory.md):
#       Phase 2     rule() translator + atomic `nft -f` apply, restore_batch()
#       Phase 3     native sets replacing ipset (set_*), parsing the ipset-restore dialect
#       Phase 4     recent / connlimit / ftp helper / trace natives
#       Phase 5     UI + status listing
# #

package ConfigServer::Firewall::NFT;

use strict;
use warnings;
use Carp qw( croak );
use parent 'ConfigServer::Firewall::Base';

our $VERSION = '0.1.0';

sub name        { return 'nft' }
sub label       { return 'nftables' }
sub implemented { return 0 }

# #
#   Capability: is the nft binary present and executable
# #

sub available
{
    my ( $self ) = @_;
    my $bin = $self->{config}{NFT};
    return ( defined $bin and $bin ne '' and -x $bin ) ? 1 : 0;
}

# #
#   Everything below is intentionally unimplemented in Phase 1. Failing loudly
#   is the point: a call reaching here means a code path was wired to this
#   backend before it was built.
# #

for my $method ( ConfigServer::Firewall::Base->interface )
{
    no strict 'refs';
    *{ __PACKAGE__ . "::$method" } = sub
    {
        croak "nftables backend: $method() is not implemented yet (FIREWALL_BACKEND=nft is under development)";
    };
}

1;
