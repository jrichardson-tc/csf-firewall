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
#   ConfigServer::Firewall::Base
#
#   Abstract base class and interface contract for firewall backends.
#
#   Division of labour
#       The backend owns the *tool invocations*: which binary is run, with what
#       arguments, what is piped to it, and how its output is interpreted.
#       The callers (csf.pl / lfd.pl) own policy: what to log, whether an error
#       is fatal, retry loops, FASTSTART queues.
#
#   Conventions
#       -   Methods that run an external tool never log or die. They return
#           the tool's error text (or '' on success) and the caller decides.
#       -   $family is 4 or 6.
#       -   $table is one of: filter | nat | raw | mangle.
#       -   Set data is exchanged in the "ipset-restore dialect" that csf
#           already produces, e.g.:
#                   add -exist cc_us 1.2.3.0/24
#           The nftables backend parses this same closed grammar, so callers
#           do not need to change when the backend does.
#
#   Test seam
#       All tool execution goes through $self->{runner}, which has the
#       signature:
#               ( \@output, $exit_status ) = $runner->( \@argv, $stdin );
#       The default runner uses IPC::Open3. Tests inject their own runner to
#       assert exactly which commands would have been run.
# #

package ConfigServer::Firewall::Base;

use strict;
use warnings;
use Carp qw( croak );
use IPC::Open3;
use Symbol qw( gensym );
use Fcntl qw( :DEFAULT :flock );
use IO::Handle;

our $VERSION = '0.1.0';

use constant LOCK_FILE => '/var/lib/csf/lock/command.lock';

# #
#   New
# #

sub new
{
    my ( $class, $config, %opt ) = @_;

    croak "$class->new requires a config hashref" unless ref $config eq 'HASH';

    my $self = bless
    {
        config      => $config,
        runner      => $opt{runner}     || \&_default_runner,
        lock_file   => $opt{lock_file}  || LOCK_FILE,
        lock_fh     => undef,
    }, $class;

    return $self;
}

# #
#   Identity
# #

sub name        { croak ref( $_[0] ) . " must implement name" }
sub label       { croak ref( $_[0] ) . " must implement label" }

# #
#   Implemented
#
#   False while a backend is still being built. csf refuses to start the
#   firewall with a backend that is not implemented, rather than starting with
#   a half-working ruleset.
# #

sub implemented { return 0 }

# #
#   Helpers › Run
#
#   @param      string|list     @argv       a single shell-style string, or an argv list
#   @param      string|undef    $stdin      data to feed on stdin
#   @returns    list                        ( \@output, $exit_status )
# #

sub _run
{
    my ( $self, $stdin, @argv ) = @_;

    my ( $out, $status ) = $self->{runner}->( \@argv, $stdin );
    $out = [] unless ref $out eq 'ARRAY';

    return ( $out, $status );
}

# #
#   Helpers › Default Runner
#
#   Mirrors what csf.pl and lfd.pl have always done: open3 with stdout and
#   stderr merged, read everything, wait, chomp.
# #

sub _default_runner
{
    my ( $argv, $stdin ) = @_;

    # writing to a tool that exited early must not kill us
    local $SIG{PIPE} = 'IGNORE';

    my $childin;
    my $childout = gensym;
    my @out;
    my $status = -1;

    my $pid = eval { open3( $childin, $childout, $childout, @{ $argv } ) };
    if ( !$pid )
    {
        return ( [ "Unable to execute [" . join( ' ', @{ $argv } ) . "]: " . ( $@ || $! ) ], -1 );
    }

    if ( defined $stdin ) { print {$childin} $stdin }
    close $childin;

    @out = <$childout>;
    waitpid( $pid, 0 );
    $status = $?;

    chomp @out;

    return ( \@out, $status );
}

# #
#   Helpers › Strip Legacy Warning
#
#   Some iptables builds print this as the first line of every command when
#   both iptables-legacy and iptables-nft tables exist. It is noise, never an
#   error.
# #

sub _strip_legacy
{
    my ( $self, $out ) = @_;

    shift @{ $out } if @{ $out } and defined $out->[0] and $out->[0] =~ /# Warning: iptables-legacy tables present/;

    return $out;
}

# #
#   Command Lock
#
#   csf, lfd and its children serialise firewall changes with an exclusive
#   flock on a shared file. This is backend independent, which is why it lives
#   in the base class (csf.pl and lfd.pl used to carry identical copies).
#
#   The handle is kept on the object, so unlock() from a forked child closes
#   that child's copy, exactly like the old package-global handle did.
# #

sub lock
{
    my ( $self ) = @_;

    my $fh;
    sysopen( $fh, $self->{lock_file}, O_RDWR | O_CREAT ) or return 0;
    flock( $fh, LOCK_EX );
    $fh->autoflush( 1 );
    seek( $fh, 0, 0 );
    truncate( $fh, 0 );
    print {$fh} $$;

    $self->{lock_fh} = $fh;

    return 1;
}

sub unlock
{
    my ( $self ) = @_;

    close( $self->{lock_fh} ) if $self->{lock_fh};
    $self->{lock_fh} = undef;

    return 1;
}

# #
#   Interface › must be implemented by every backend
#
#   Sets
#       set_create( $set )                              -> $err
#       set_load( \@lines, create_set => $set )         -> $err
#       set_add( $set, $ip )                            -> $err
#       set_del( $set, $ip )                            -> $err
#       set_swap( $from, $to )                          -> ( $swap_err, $flush_err, $destroy_err )
#       set_flush( $set )                               -> $err
#       set_save( )                                     -> @lines
#       set_available( )                                -> bool
#
#   Batched rule load (FASTSTART)
#       restore_batch( $family, $table, \@lines )       -> @results
#
#   Persistence (FASTSTART across reboot)
#       can_save( $family )                             -> bool
#       save( $family )                                 -> @lines
#       restore( $family, \@lines )                     -> @results
#
#   Liveness
#       loaded_cmd( )                                   -> $shell_command
#       loaded_state( @output )                         -> 'loaded' | 'missing' | 'locked'
#
#   Rule execution
#       rule( $line, $command )                         -> @output
#           Execute one rule given in csf's iptables-style command syntax.
#           Only called for backends whose name ne 'iptables'.
# #

# #
#   Optional › batch / teardown
#
#   Backends that can apply a whole ruleset atomically (nft) override these.
#   For the others they are harmless no-ops, so csf can call them
#   unconditionally.
#
#       begin( )        start accumulating rules instead of applying each one
#       commit( )       apply everything accumulated; returns error lines, () on success
#       abort( )        throw the accumulated rules away
#       in_batch( )     true between begin() and commit()/abort()
#       teardown( )     remove the firewall this backend installed (csf -f)
# #

sub begin       { return }
sub commit      { return () }
sub abort       { return }
sub in_batch    { return 0 }
sub teardown    { return () }

# which sets contain this address (csf -g); only the nft backend lists sets this way
sub set_find    { return () }

my @INTERFACE = qw(
    set_create set_load set_add set_del set_swap set_flush set_save set_available
    restore_batch can_save save restore loaded_cmd loaded_state rule
);

sub interface { return @INTERFACE }

for my $method ( @INTERFACE )
{
    no strict 'refs';
    *{ __PACKAGE__ . "::$method" } = sub { croak ref( $_[0] ) . " must implement $method" };
}

1;
