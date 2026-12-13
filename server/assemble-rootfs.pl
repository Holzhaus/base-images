#!/usr/bin/perl
# Assemble a minimal root filesystem for the distroless prod image.
#
# Usage: assemble-rootfs.pl <outdir> <base-status.d> <deny-file> <root-package>...
#
# Starting from the given root packages, walks the dpkg dependency graph of the
# *installed* packages and copies the files of every package that is not already
# provided by the distroless base image (<base-status.d>) or listed in the deny
# file (shells, package managers, coreutils, ...) into <outdir>. A dpkg status
# stanza is written to <outdir>/var/lib/dpkg/status.d/ for each copied package
# so vulnerability scanners can see them.
use strict;
use warnings;
use Cwd qw(realpath);
use File::Basename qw(dirname basename);
use File::Path qw(make_path);

my ( $out, $base_dir, $deny_file, @roots ) = @ARGV;
die "usage: $0 outdir base-status.d deny-file root...\n" unless @roots;

# --- installed packages ------------------------------------------------------
my ( %deps, %provides, %installed );
open( my $q, '-|', 'dpkg-query', '-W', '-f', '${Package}\t${Pre-Depends}, ${Depends}\t${Provides}\n' ) or die $!;
while (<$q>) {
    chomp;
    my ( $name, $depends, $prov ) = split /\t/, $_, 3;
    $installed{$name} = 1;
    $deps{$name}      = $depends // '';
    for my $p ( split /\s*,\s*/, ( $prov // '' ) ) {
        $p =~ s/\s*\(.*\)//;
        $p =~ s/:any$//;
        push @{ $provides{$p} }, $name if length $p;
    }
}
close $q;

# --- skip sets ---------------------------------------------------------------
my %skip;
opendir( my $d, $base_dir ) or die "$base_dir: $!";
for my $f ( readdir $d ) {
    next if $f =~ /^\./ || $f =~ /\.md5sums$/;
    $skip{$f} = 'base';
}
closedir $d;
open( my $df, '<', $deny_file ) or die "$deny_file: $!";
while (<$df>) {
    s/#.*//;
    s/\s+//g;
    $skip{$_} = 'deny' if length;
}
close $df;

# --- dependency closure ------------------------------------------------------
my ( %seen, @order, @queue );
sub resolve {
    my ($alt) = @_;
    $alt =~ s/\s*\(.*?\)//g;    # version constraints
    $alt =~ s/\s*\[.*?\]//g;    # arch restrictions
    $alt =~ s/\s*<.*?>//g;      # build profiles
    $alt =~ s/:any$//;
    $alt =~ s/^\s+|\s+$//g;
    return $alt if $installed{$alt};
    return ${ $provides{$alt} }[0] if $provides{$alt};
    return;
}
for my $r (@roots) {
    my $p = resolve($r) // die "root package '$r' is not installed\n";
    push @queue, $p;
}
while ( defined( my $p = shift @queue ) ) {
    next if $seen{$p}++;
    die "root/dependency '$p' is not installed\n" unless $installed{$p};
    next if $skip{$p};
    push @order, $p;
    for my $group ( split /\s*,\s*/, $deps{$p} ) {
        next unless length $group;
        my @alts = split /\s*\|\s*/, $group;
        # Prefer an alternative that is already provided by the base/deny sets.
        my ($pick) = grep { defined } map { resolve($_) } @alts;
        push @queue, $pick if defined $pick;
    }
}

# --- file lists --------------------------------------------------------------
my $excl = qr{^/usr/share/(doc|man|info|lintian|locale|bash-completion|menu|help|gtk-doc|doc-base|common-licenses)(/|$)};
my %files;
for my $p (@order) {
    open( my $l, '-|', 'dpkg', '-L', $p ) or die $!;
    while ( my $path = <$l> ) {
        chomp $path;
        next if $path =~ $excl;
        next if -d $path && !-l $path;
        next unless -e $path || -l $path;
        # Canonicalise the directory so usr-merge symlinks (/lib, /bin) do not
        # become real directories in the output.
        my $dir = realpath( dirname($path) ) // next;
        $files{ $dir . '/' . basename($path) } = 1;
    }
    close $l;
}

make_path($out);
my $list = "$out/.filelist";
open( my $lf, '>', $list ) or die $!;
print $lf "$_\0" for sort keys %files;
close $lf;
system( 'sh', '-c', "tar --create --no-recursion --null --files-from='$list' --file=- | tar --extract --directory='$out' --file=-" ) == 0 or die "tar failed\n";
unlink $list;

# --- dpkg metadata for scanners ---------------------------------------------
make_path("$out/var/lib/dpkg/status.d");
for my $p (@order) {
    open( my $s, '-|', 'dpkg-query', '-s', $p ) or die $!;
    local $/;
    my $stanza = <$s>;
    close $s;
    $stanza =~ s/^Conffiles:\n(?: .*\n)*//m;
    open( my $o, '>', "$out/var/lib/dpkg/status.d/$p" ) or die $!;
    print $o $stanza;
    close $o;
}

print STDERR "assembled ", scalar(@order), " packages, ", scalar( keys %files ), " files\n";
print STDERR "  $_\n" for @order;
