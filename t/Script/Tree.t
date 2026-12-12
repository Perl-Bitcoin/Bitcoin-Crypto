use Test2::V0;
use Bitcoin::Crypto qw(btc_script_tree btc_tapscript);
use Bitcoin::Crypto::Constants qw(:script);
use Bitcoin::Crypto::Util qw(from_format to_format tagged_hash);
use Bitcoin::Crypto::Script::Tree::Leaf;

subtest 'should calculate tree root' => sub {

	# this example is a modified test case from BIP341
	my $tree = btc_script_tree->new(
		tree => [
			{
				id => 'test1',
				leaf_version => TAPSCRIPT_LEAF_VERSION,
				script => [hex => '2071981521ad9fc9036687364118fb6ccd2035b96a423c59c5430e98310a11abe2ac']
			},
			[
				{
					id => 'test2',
					leaf_version => TAPSCRIPT_LEAF_VERSION,
					script => [hex => '20d5094d2dbe9b76e2c245a2b89b6006888952e2faa6a149ae318d69e520617748ac']
				},
				{
					id => 'test3',
					leaf_version => TAPSCRIPT_LEAF_VERSION,
					script => [hex => '20c440b462ad48c7a77f94cd4532d8f2119dcebbd7c9764557e62726419b08ad4cac']
				}
			]
		]
	);

	my $tree_prehashed = btc_script_tree->new(
		tree => [
			{hash => [hex => 'f154e8e8e17c31d3462d7132589ed29353c6fafdb884c5a6e04ea938834f0d9d']},
			[
				{
					leaf_version => TAPSCRIPT_LEAF_VERSION,
					script => [hex => '20d5094d2dbe9b76e2c245a2b89b6006888952e2faa6a149ae318d69e520617748ac']
				},
				{hash => [hex => 'd7485025fceb78b9ed667db36ed8b8dc7b1f0b307ac167fa516fe4352b9f4ef7']},
			]
		]
	);

	my $tree_from_path = btc_script_tree->from_path(
		{
			leaf_version => TAPSCRIPT_LEAF_VERSION,
			script => [hex => '20d5094d2dbe9b76e2c245a2b89b6006888952e2faa6a149ae318d69e520617748ac']
		}, [
			[hex => 'd7485025fceb78b9ed667db36ed8b8dc7b1f0b307ac167fa516fe4352b9f4ef7'],
			[hex => 'f154e8e8e17c31d3462d7132589ed29353c6fafdb884c5a6e04ea938834f0d9d'],
		]
	);
	is(
		to_format [hex => $tree->get_merkle_root],
		'2f6b2c5397b6d68ca18e09a3f05161668ffe93a988582d55c6f07bd5b3329def',
		'merkle root ok'
	);

	is(
		to_format [hex => $tree_prehashed->get_merkle_root],
		'2f6b2c5397b6d68ca18e09a3f05161668ffe93a988582d55c6f07bd5b3329def',
		'prehashed merkle root ok'
	);

	is(
		to_format [hex => $tree_from_path->get_merkle_root],
		'2f6b2c5397b6d68ca18e09a3f05161668ffe93a988582d55c6f07bd5b3329def',
		'path merkle root ok'
	);
};

subtest 'tree merkle root should be equal to the hash of the single tree element' => sub {
	my $root = '2f6b2c5397b6d68ca18e09a3f05161668ffe93a988582d55c6f07bd5b3329def';
	my $tree_root_only = btc_script_tree->new(tree => [{hash => [hex => $root]}]);

	is(
		to_format [hex => $tree_root_only->get_merkle_root],
		$root,
		'precalculated merkle root ok'
	);
};

subtest 'should create a tree using from_path with empty path' => sub {
	ok lives {
		btc_script_tree->from_path(
			{
				leaf_version => TAPSCRIPT_LEAF_VERSION,
				script => [hex => '20d5094d2dbe9b76e2c245a2b89b6006888952e2faa6a149ae318d69e520617748ac']
			},
			[]
		);
	};
};

subtest 'should handle tree leaves' => sub {
	my $tree = btc_script_tree->new(
		tree => [
			{
				leaf_version => TAPSCRIPT_LEAF_VERSION,
				script => [hex => '2071981521ad9fc9036687364118fb6ccd2035b96a423c59c5430e98310a11abe2ac']
			},
			{
				id => 'named',
				leaf_version => TAPSCRIPT_LEAF_VERSION,
				script => [hex => '20d5094d2dbe9b76e2c245a2b89b6006888952e2faa6a149ae318d69e520617748ac']
			},
		]
	);

	is to_format [
		hex => $tree->get_leaf([hex => 'f154e8e8e17c31d3462d7132589ed29353c6fafdb884c5a6e04ea938834f0d9d'])->hash
		],
		'f154e8e8e17c31d3462d7132589ed29353c6fafdb884c5a6e04ea938834f0d9d', 'hash of the unnamed element ok';

	is to_format [hex => $tree->get_leaf('named')->hash],
		'737ed1fe30bc42b8022d717b44f0d93516617af64a64753b7a06bf16b26cd711', 'hash of the named element ok';

	my $leaves = $tree->get_leaves;
	is scalar @$leaves, 2, 'leaves count ok';
	is to_format [hex => $leaves->[0]->hash],
		'f154e8e8e17c31d3462d7132589ed29353c6fafdb884c5a6e04ea938834f0d9d', 'first leaf ok';
	is to_format [hex => $leaves->[1]->hash],
		'737ed1fe30bc42b8022d717b44f0d93516617af64a64753b7a06bf16b26cd711', 'second leaf ok';
};

subtest 'should return tree paths' => sub {

	# random blockchain addresses as scripts - we don't need the scripts to
	# actually be spendable for this test
	my $tree = btc_script_tree->new(
		tree => [
			{
				leaf_version => TAPSCRIPT_LEAF_VERSION,
				script => [address => '3KWNverZRyoGfaAMPmZMeUacJPjxQaQ1V2'],
			},
			[
				{
					leaf_version => TAPSCRIPT_LEAF_VERSION,
					script => [address => '39UmMHarsXD9gmMTMCVhr2zM5RRVfcUd5e'],
				},
				{
					id => '3rd',    # hex: 337264
					leaf_version => TAPSCRIPT_LEAF_VERSION,
					script => [address => '3MwAixsvN1gDsXcqu9D9ZdeE4DkiDrHb47'],
				}
			]
		],
	);

	my $paths = {map { $_->id => $_->path } @{$tree->get_leaves}};
	is [sort map { to_format [hex => $_] } keys %$paths],
		[
			'337264',
			'8247536dbfa720a16aedb485b193407e00b1fa056d694e637589adbc48826b26',
			'8f0befb0caab67336b9ec250ebf3b8fea4c966e68b45d7a8d321570cf87519cf',
		],
		'tree keys ok';

	my $id;

	$id = '3rd';
	is [map { to_format [hex => $_] } @{$paths->{$id}}], [
		'8f0befb0caab67336b9ec250ebf3b8fea4c966e68b45d7a8d321570cf87519cf',
		'8247536dbfa720a16aedb485b193407e00b1fa056d694e637589adbc48826b26',
		],
		'paths for leaf 3rd ok';

	$id = from_format [hex => '8f0befb0caab67336b9ec250ebf3b8fea4c966e68b45d7a8d321570cf87519cf'];
	is [map { to_format [hex => $_] } @{$paths->{$id}}], [
		'bd576efc9e01b6f6a8eb537837e74e4b8d2b5c2aa1e11f01e4fdf27db71029e0',
		'8247536dbfa720a16aedb485b193407e00b1fa056d694e637589adbc48826b26',
		],
		'paths leaf #8f0be ok';

	$id = from_format [hex => '8247536dbfa720a16aedb485b193407e00b1fa056d694e637589adbc48826b26'];
	is [map { to_format [hex => $_] } @{$paths->{$id}}], [
		'95b40f13741c20dc695ca47e71c8207668617a819413d7e0f63ab3b0b43851d5',
		],
		'paths for leaf #82475 ok';
};

subtest 'should correctly handle duplicated leaves with no ids' => sub {
	my $tree = btc_script_tree->new(
		tree => [
			{
				leaf_version => TAPSCRIPT_LEAF_VERSION,
				script => btc_tapscript->new->add('OP_1'),
			},
			[
				{
					leaf_version => TAPSCRIPT_LEAF_VERSION,
					script => btc_tapscript->new->add('OP_1'),
				},
				{
					leaf_version => TAPSCRIPT_LEAF_VERSION,
					script => btc_tapscript->new->add('OP_1'),
				},
			]
		]
	);

	my $leaves = $tree->get_leaves;
	is scalar @$leaves, 3, 'leaves count ok';

	my $hash = $leaves->[0]->hash;
	ok $hash eq $leaves->[1]->hash && $hash eq $leaves->[2]->hash, 'hashes ok';
	is $leaves->[0]->depth, 1, 'first leaf depth ok';
	is $leaves->[1]->depth, 2, 'second leaf depth ok';
	is $leaves->[2]->depth, 2, 'third leaf depth ok';

	my $branch_hash = tagged_hash(
		'TapBranch',
		$hash . $hash
	);

	is $tree->get_merkle_root,
		tagged_hash(
			'TapBranch',
			$hash . $branch_hash
		),
		'merkle root ok';

	is _hex_arr($leaves->[0]->path), _hex_arr([$branch_hash]), 'path from leaf 1 ok';
	is _hex_arr($leaves->[1]->path), _hex_arr([$hash, $hash]), 'path from leaf 2 ok';
	is _hex_arr($leaves->[2]->path), _hex_arr([$hash, $hash]), 'path from leaf 3 ok';
};

subtest 'should not use tree leaves in multiple trees' => sub {
	my $leaf = Bitcoin::Crypto::Script::Tree::Leaf->new(
		leaf_version => TAPSCRIPT_LEAF_VERSION,
		script => btc_tapscript->new->add('OP_1'),
	);

	btc_script_tree->new(tree => [$leaf, {hash => "\x01" x 32}])->get_merkle_root;
	is $leaf->path, [], 'leaf path unaffected after new';

	btc_script_tree->from_path($leaf, ["\x01" x 32])->get_merkle_root;
	is $leaf->path, [], 'leaf path unaffected after from_path';
};

subtest 'should get rid of extra branches in tree structure' => sub {
	my $tree = btc_script_tree->new(
		tree => [
			[
				{
					leaf_version => TAPSCRIPT_LEAF_VERSION,
					script => btc_tapscript->new->add('OP_1'),
				},
			],
			[
				{
					leaf_version => TAPSCRIPT_LEAF_VERSION,
					script => btc_tapscript->new->add('OP_1'),
				},
				[
					{
						leaf_version => TAPSCRIPT_LEAF_VERSION,
						script => btc_tapscript->new->add('OP_1'),
					},
				],
			]
		]
	);

	is [map { $_->depth } @{$tree->get_leaves}], [1, 2, 2], 'depths ok';
};

subtest 'should raise an exception when encountering an empty branch' => sub {
	my $tree = btc_script_tree->new(
		tree => [
			{
				leaf_version => TAPSCRIPT_LEAF_VERSION,
				script => btc_tapscript->new->add('OP_1'),
			},
			[
			]
		]
	);

	my $ex = dies { $tree->get_merkle_root };
	isa_ok $ex, 'Bitcoin::Crypto::Exception::ScriptTree';
	like $ex, qr{unknown tree leaf}, 'error ok';
};

subtest 'should raise an exception when encountering branch with three leaves' => sub {
	my $tree = btc_script_tree->new(
		tree => [
			{
				leaf_version => TAPSCRIPT_LEAF_VERSION,
				script => btc_tapscript->new->add('OP_1'),
			},
			[
				{
					leaf_version => TAPSCRIPT_LEAF_VERSION,
					script => btc_tapscript->new->add('OP_1'),
				},
			],
			{
				leaf_version => TAPSCRIPT_LEAF_VERSION,
				script => btc_tapscript->new->add('OP_1'),
			},
		]
	);

	my $ex = dies { $tree->get_merkle_root };
	isa_ok $ex, 'Bitcoin::Crypto::Exception::ScriptTree';
	like $ex, qr{not a binary tree}, 'error ok';
};

subtest 'should disallow invalid leaf version values' => sub {
	ok dies {
		Bitcoin::Crypto::Script::Tree::Leaf->new(
			script => btc_tapscript->new,
			leaf_version => 0x51,
		);
	}, 'odd version ok';

	ok dies {
		Bitcoin::Crypto::Script::Tree::Leaf->new(
			script => btc_tapscript->new,
			leaf_version => 0x50,
		);
	}, '0x50 version ok';

	ok lives {
		Bitcoin::Crypto::Script::Tree::Leaf->new(
			script => btc_tapscript->new,
			leaf_version => 0x52,
		);
	}, 'even version ok';
};

done_testing;

sub _hex_arr
{
	my ($arg) = @_;

	return [map { to_format [hex => $_] } @{$arg}];
}

