#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);

BEGIN {
	use_ok('Net::Firewall::BlockerHelper') || print "Bail out!\n";
}

# A failed ban or unban must leave the backend's ban list as it was, so that
# trying again actually runs the commands again rather than being taken for
# already done.

my $dir         = tempdir( CLEANUP => 1 );
my $log         = $dir . '/log';
my $broken_flag = $dir . '/broken';

# Logs each call, then fails anything not a read while the broken flag exists.
# The output keeps blank_reload_error happy and gives aws_wafv2 a lock token.
my $command = $dir . '/command';
open( my $command_fh, '>', $command ) || die( 'could not write "' . $command . '"... ' . $! );
print $command_fh '#!/bin/sh
echo "$*" >> "' . $log . '"
case "$*" in
	*get-ip-set*) ;;
	*) if [ -e "' . $broken_flag . '" ]; then echo broken; exit 1; fi ;;
esac
echo "\"LockToken\": \"abc\""
';
close($command_fh);
chmod( 0755, $command );

sub break_command {
	open( my $fh, '>', $broken_flag ) || die( 'could not write "' . $broken_flag . '"... ' . $! );
	close($fh);
}

sub calls {
	open( my $fh, '<', $log ) || return 0;
	my @lines = <$fh>;
	return scalar(@lines);
}

my $blocklist = $dir . '/blocklist';

sub blocklist_content {
	open( my $fh, '<', $blocklist ) || die( 'could not read "' . $blocklist . '"... ' . $! );
	local $/;
	return scalar(<$fh>);
}

my %backends = (
	azure       => { resource_group => 'rg', nsg => 'nsg', rule => 'rule', az_cmd => $command },
	aws_wafv2   => { name4 => 'v4', id4 => 'id4', aws_cmd => $command },
	cloud_armor => { policy => 'policy', gcloud_cmd => $command },
	file_reload => { file => $blocklist, reload => $command },
);

my @kinds = (
	{ ban => 'ban',      unban => 'unban',      list => 'list',      item => '192.0.2.4' },
	{ ban => 'ban_cidr', unban => 'unban_cidr', list => 'list_cidr', item => '198.51.100.0/24' },
);

foreach my $backend ( sort( keys(%backends) ) ) {
	my $fw = Net::Firewall::BlockerHelper->new(
		backend   => $backend,
		name      => 'ssh',
		self_heal => 0,
		options   => $backends{$backend},
	);
	$fw->init_backend;

	foreach my $kind (@kinds) {
		my ( $ban, $unban, $list, $item ) = @{$kind}{qw(ban unban list item)};

		break_command();
		eval { $fw->$ban( ban => $item ); };
		ok( $@, $backend . ' ' . $ban . ' failure is raised' );
		is_deeply( [ $fw->$list ], [], $backend . ' failed ' . $ban . ' is not left in the ban list' );
		if ( $backend eq 'file_reload' ) {
			unlike( blocklist_content(), qr/\Q$item\E/, 'failed ' . $ban . ' is not left in the file' );
		}

		unlink($broken_flag);
		my $calls_before = calls();
		eval { $fw->$ban( ban => $item ); };
		is( $@, '', $backend . ' ' . $ban . ' retry works' );
		cmp_ok( calls(), '>', $calls_before, $backend . ' ' . $ban . ' retry ran the command' );
		is_deeply( [ $fw->$list ], [$item], $backend . ' ' . $ban . ' retry is in the ban list' );

		break_command();
		eval { $fw->$unban( ban => $item ); };
		ok( $@, $backend . ' ' . $unban . ' failure is raised' );
		is_deeply( [ $fw->$list ], [$item], $backend . ' failed ' . $unban . ' stays in the ban list' );
		if ( $backend eq 'file_reload' ) {
			like( blocklist_content(), qr/\Q$item\E/, 'failed ' . $unban . ' stays in the file' );
		}

		unlink($broken_flag);
		$calls_before = calls();
		eval { $fw->$unban( ban => $item ); };
		is( $@, '', $backend . ' ' . $unban . ' retry works' );
		cmp_ok( calls(), '>', $calls_before, $backend . ' ' . $unban . ' retry ran the command' );
		is_deeply( [ $fw->$list ], [], $backend . ' ' . $unban . ' retry is out of the ban list' );
	} ## end foreach my $kind (@kinds)
} ## end foreach my $backend ( sort( keys...))

# a file that can not be opened rolls back as well
{
	my $fw = Net::Firewall::BlockerHelper->new(
		backend   => 'file_reload',
		name      => 'ssh',
		self_heal => 0,
		options   => { file => $blocklist },
	);
	$fw->init_backend;
	$fw->{backend_obj}{options}{file} = $dir . '/missing/blocklist';
	eval { $fw->ban( ban => '192.0.2.4' ); };
	ok( $@, 'file_reload unwritable file is raised' );
	is_deeply( [ $fw->list ], [], 'file_reload unwritable file leaves the ban list as it was' );
}

done_testing();
