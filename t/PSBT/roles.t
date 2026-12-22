use Test2::V0;
use Bitcoin::Crypto qw(btc_transaction btc_prv btc_psbt btc_script btc_tapscript btc_script_tree);
use Bitcoin::Crypto::Constants qw(:transaction :sighash :script);
use Bitcoin::Crypto::Util qw(to_format);
use Bitcoin::Crypto::Transaction::Output;

################################################################################
# This tests PSBT-specific roles
################################################################################

my $priv = btc_prv->from_serialized("\x01" x 32);
my $priv2 = btc_prv->from_serialized("\x02" x 32);
my $priv3 = btc_prv->from_serialized("\x03" x 32);
my $fake_txid = [hex => '1d350125e4839360ade708a32c64548b0ffde92421bc3348eaf07a55ad875651'];

my @fields = (
	{
		type => 'PSBT_GLOBAL_VERSION',
		value => 2,
	},
	{
		type => 'PSBT_GLOBAL_TX_VERSION',
		value => 2,
	},
	{
		type => 'PSBT_GLOBAL_OUTPUT_COUNT',
		value => 1,
	},
	{
		type => 'PSBT_OUT_AMOUNT',
		index => 0,
		value => 10_000,
	},
	{
		type => 'PSBT_OUT_SCRIPT',
		index => 0,
		value => [address => $priv->get_public_key->get_taproot_address],
	},
	{
		type => 'PSBT_GLOBAL_TX_MODIFIABLE',
		value => {
			inputs_modifiable => !!1,
			outputs_modifiable => !!1,
		}
	},
);

subtest 'should sign and set final signatures when finalizing P2PKH input' => sub {
	my $utxo_tx = btc_transaction->new;

	# utxo input is mandatory, so make a fake one
	$utxo_tx->add_input(
		utxo => [$fake_txid, 0],
	);

	# utxo output will be used for signing
	$utxo_tx->add_output(
		value => 10_000,
		locking_script => [address => $priv->get_public_key->get_legacy_address],
	);

	my $psbt = build_psbt(
		[[$utxo_tx->get_hash, 0]],
		@fields,
		{
			type => 'PSBT_IN_NON_WITNESS_UTXO',
			index => 0,
			value => $utxo_tx,
		},
	);

	is $psbt->sign($priv), 1, 'an input was signed';
	check_modifiable($psbt);
	$psbt->finalize;

	ok lives { $psbt->get_transaction->verify }, 'verification passed';
};

subtest 'should sign and set final signatures when finalizing P2SH(P2MS) input' => sub {
	my $script = btc_script->from_standard(
		P2MS => [
			1,
			$priv->get_public_key->to_serialized,
			$priv2->get_public_key->to_serialized,
		]
	);

	my $utxo_tx = btc_transaction->new;

	# utxo input is mandatory, so make a fake one
	$utxo_tx->add_input(
		utxo => [$fake_txid, 0],
	);

	# utxo output will be used for signing
	$utxo_tx->add_output(
		value => 10_000,
		locking_script => [address => $script->get_legacy_address],
	);

	my $psbt = build_psbt(
		[[$utxo_tx->get_hash, 0]],
		@fields,
		{
			type => 'PSBT_IN_NON_WITNESS_UTXO',
			index => 0,
			value => $utxo_tx,
		},
		{
			type => 'PSBT_IN_REDEEM_SCRIPT',
			index => 0,
			value => $script,
		},
	);

	# NOTE: this is 1-of-2, but signed by both parties - should arbitrarily
	# choose one
	is $psbt->sign($priv2), 1, 'an input was signed with second priv';
	is $psbt->sign($priv), 1, 'an input was signed with first priv';
	check_modifiable($psbt);
	$psbt->finalize;

	ok lives { $psbt->get_transaction->verify }, 'verification passed';
};

subtest 'should sign and set final signatures when finalizing P2SH(P2WPKH) input' => sub {
	my $psbt = build_psbt(
		[[$fake_txid, 0]],
		@fields,
		{
			type => 'PSBT_IN_WITNESS_UTXO',
			index => 0,
			value => Bitcoin::Crypto::Transaction::Output->new(
				value => 10_000,
				locking_script => [address => $priv->get_public_key->get_compat_address],
			),
		},
		{
			type => 'PSBT_IN_REDEEM_SCRIPT',
			index => 0,
			value => $priv->get_public_key->witness_program,
		},
	);

	is $psbt->sign($priv), 1, 'an input was signed';
	check_modifiable($psbt);
	$psbt->finalize;

	ok lives { $psbt->get_transaction->verify }, 'verification passed';
};

subtest 'should sign and set final signatures when finalizing P2WPKH input' => sub {
	my $psbt = build_psbt(
		[[$fake_txid, 0]],
		@fields,
		{
			type => 'PSBT_IN_WITNESS_UTXO',
			index => 0,
			value => Bitcoin::Crypto::Transaction::Output->new(
				value => 10_000,
				locking_script => [address => $priv->get_public_key->get_segwit_address],
			),
		},
	);

	is $psbt->sign($priv), 1, 'an input was signed';
	check_modifiable($psbt);
	$psbt->finalize;

	ok lives { $psbt->get_transaction->verify }, 'verification passed';
};

subtest 'should sign and set final signatures when finalizing P2WSH(P2MS) input' => sub {
	my $script = btc_script->from_standard(
		P2MS => [
			2,
			$priv->get_public_key->to_serialized,
			$priv2->get_public_key->to_serialized,
		]
	);

	my $psbt = build_psbt(
		[[$fake_txid, 0]],
		@fields,
		{
			type => 'PSBT_IN_WITNESS_UTXO',
			index => 0,
			value => Bitcoin::Crypto::Transaction::Output->new(
				value => 10_000,
				locking_script => [address => $script->get_segwit_address],
			),
		},
		{
			type => 'PSBT_IN_WITNESS_SCRIPT',
			index => 0,
			value => $script,
		},
		{
			type => 'PSBT_IN_SIGHASH_TYPE',
			index => 0,
			value => SIGHASH_NONE,
		},
	);

	is $psbt->sign($priv2), 1, 'an input was signed with second priv';
	is $psbt->sign($priv), 1, 'an input was signed with first priv';
	check_modifiable($psbt, SIGHASH_NONE);
	$psbt->finalize;

	ok lives { $psbt->get_transaction->verify }, 'verification passed';
};

subtest 'should sign and set final signatures when finalizing P2SH(P2WSH(P2MS)) input' => sub {
	my $script = btc_script->from_standard(
		P2MS => [
			2,
			$priv->get_public_key->to_serialized,
			$priv2->get_public_key->to_serialized,
		]
	);

	my $psbt = build_psbt(
		[[$fake_txid, 0]],
		@fields,
		{
			type => 'PSBT_IN_WITNESS_UTXO',
			index => 0,
			value => Bitcoin::Crypto::Transaction::Output->new(
				value => 10_000,
				locking_script => [address => $script->get_compat_address],
			),
		},
		{
			type => 'PSBT_IN_WITNESS_SCRIPT',
			index => 0,
			value => $script,
		},
		{
			type => 'PSBT_IN_REDEEM_SCRIPT',
			index => 0,
			value => $script->witness_program,
		},
		{
			type => 'PSBT_IN_SIGHASH_TYPE',
			index => 0,
			value => SIGHASH_SINGLE,
		},
	);

	is $psbt->sign($priv), 1, 'an input was signed with second priv';
	is $psbt->sign($priv2), 1, 'an input was signed with first priv';
	check_modifiable($psbt, SIGHASH_SINGLE);
	$psbt->finalize;

	ok lives { $psbt->get_transaction->verify }, 'verification passed';
};

subtest 'should sign and set final signatures when finalizing P2TR key input' => sub {
	my $fake_merkle_root = [hex => "1d358125e4839360ade708a32c64548b0ffde92421bc3348eaf07a55ad775651"];
	my $tree = btc_script_tree->new(tree => [{hash => $fake_merkle_root}]);

	my $psbt = build_psbt(
		[[$fake_txid, 0], [$fake_txid, 1]],
		@fields,
		{
			type => 'PSBT_IN_WITNESS_UTXO',
			index => 0,
			value => Bitcoin::Crypto::Transaction::Output->new(
				value => 5000,
				locking_script => [address => $priv->get_public_key->get_taproot_address],
			),
		},
		{
			type => 'PSBT_IN_WITNESS_UTXO',
			index => 1,
			value => Bitcoin::Crypto::Transaction::Output->new(
				value => 5000,
				locking_script => [address => $priv->get_public_key->get_taproot_address($tree)],
			),
		},
		{
			type => 'PSBT_IN_TAP_MERKLE_ROOT',
			index => 1,
			value => $fake_merkle_root,
		},
	);

	is $psbt->sign($priv), 2, 'both inputs were signed';
	check_modifiable($psbt);
	$psbt->finalize;

	ok lives { $psbt->get_transaction->verify }, 'verification passed';
};

subtest 'should sign and set final signatures when finalizing P2TR script input' => sub {
	my $tree = btc_script_tree->new(
		tree => [
			{
				id => 'test',
				script => btc_tapscript->new
					->push($priv->get_taproot_output_key->get_public_key->get_xonly_key)
					->add('OP_CHECKSIG')
					->push($priv2->get_taproot_output_key->get_public_key->get_xonly_key)
					->add('OP_CHECKSIGADD')
					->add('OP_2')
					->add('OP_NUMEQUAL'),
				leaf_version => TAPSCRIPT_LEAF_VERSION,
			},
			{
				script => btc_tapscript->new->add('OP_1'),
				leaf_version => TAPSCRIPT_LEAF_VERSION,
			}
		]
	);

	my $psbt = build_psbt(
		[[$fake_txid, 0]],
		@fields,
		{
			type => 'PSBT_IN_WITNESS_UTXO',
			index => 0,
			value => Bitcoin::Crypto::Transaction::Output->new(
				value => 10000,
				locking_script => [address => $priv3->get_public_key->get_taproot_address($tree)],
			),
		},
		{
			type => 'PSBT_IN_TAP_LEAF_SCRIPT',
			index => 0,
			key => $tree->get_control_block('test', $priv3->get_public_key),
			value => $tree->get_leaf('test'),
		},
	);

	is $psbt->sign($priv2), 1, 'input signed ok';
	ok dies { $psbt->finalize }, 'finalization dies with one signature ok';
	is $psbt->sign($priv->get_taproot_output_key), 1, 'input signed ok';
	check_modifiable($psbt);
	$psbt->finalize;

	ok lives { $psbt->get_transaction->verify }, 'verification passed';
};

subtest 'should detect wrong sighash in the signatures' => sub {
	my $psbt = build_psbt(
		[[$fake_txid, 0]],
		@fields,
		{
			type => 'PSBT_IN_WITNESS_UTXO',
			index => 0,
			value => Bitcoin::Crypto::Transaction::Output->new(
				value => 10_000,
				locking_script => [address => $priv->get_public_key->get_segwit_address],
			),
		},
		{
			type => 'PSBT_IN_SIGHASH_TYPE',
			index => 0,
			value => SIGHASH_ALL | SIGHASH_ANYONECANPAY,
		},
	);

	is $psbt->sign($priv), 1, 'an input was signed';
	$psbt->get_field('PSBT_IN_SIGHASH_TYPE', 0)->set_value(SIGHASH_ALL);

	my $ex = dies { $psbt->finalize };
	isa_ok $ex, 'Bitcoin::Crypto::Exception::PSBT';
	like $ex, qr{bad sighash}, 'exception ok';
};

subtest 'should skip checking sighash in empty taproot signatures' => sub {
	my $tree = btc_script_tree->new(
		tree => [
			{
				id => 'test',
				script => btc_tapscript->new
					->push($priv->get_taproot_output_key->get_public_key->get_xonly_key)
					->add('OP_CHECKSIG')
					->push($priv2->get_taproot_output_key->get_public_key->get_xonly_key)
					->add('OP_CHECKSIGADD')
					->add('OP_1')
					->add('OP_NUMEQUAL'),
				leaf_version => TAPSCRIPT_LEAF_VERSION,
			},
			{
				script => btc_tapscript->new->add('OP_1'),
				leaf_version => TAPSCRIPT_LEAF_VERSION,
			}
		]
	);

	my $psbt = build_psbt(
		[[$fake_txid, 0]],
		@fields,
		{
			type => 'PSBT_IN_WITNESS_UTXO',
			index => 0,
			value => Bitcoin::Crypto::Transaction::Output->new(
				value => 10000,
				locking_script => [address => $priv3->get_public_key->get_taproot_address($tree)],
			),
		},
		{
			type => 'PSBT_IN_TAP_LEAF_SCRIPT',
			index => 0,
			key => $tree->get_control_block('test', $priv3->get_public_key),
			value => $tree->get_leaf('test'),
		},
		{
			type => 'PSBT_IN_SIGHASH_TYPE',
			index => 0,
			value => SIGHASH_ALL | SIGHASH_ANYONECANPAY,
		},
	);

	is $psbt->sign($priv), 1, 'input signed ok';
	$psbt->finalize;

	ok lives { $psbt->get_transaction->verify }, 'verification passed';
};

subtest 'should detect finalization state and remove unneeded fields after successful finalization' => sub {
	my $psbt = build_psbt(
		[[$fake_txid, 0]],
		@fields,
		{
			type => 'PSBT_IN_WITNESS_UTXO',
			index => 0,
			value => Bitcoin::Crypto::Transaction::Output->new(
				value => 10_000,
				locking_script => [address => $priv->get_public_key->get_segwit_address],
			),
		},
		{
			type => 'PSBT_IN_SIGHASH_TYPE',
			index => 0,
			value => SIGHASH_NONE | SIGHASH_ANYONECANPAY,
		},
	);

	is $psbt->sign($priv), 1, 'an input was signed';
	ok !$psbt->is_final, 'psbt not final ok';
	$psbt->finalize;
	ok $psbt->is_final, 'psbt final ok';

	is [$psbt->get_all_fields('PSBT_IN_PARTIAL_SIG', 0)], [], 'partial signatures removed ok';
	is [$psbt->get_all_fields('PSBT_IN_SIGHASH_TYPE', 0)], [], 'sighash type removed ok';
};

subtest 'should raise an exception when finalization fails' => sub {
	my $psbt = build_psbt(
		[[$fake_txid, 0]],
		@fields,
		{
			type => 'PSBT_IN_WITNESS_UTXO',
			index => 0,
			value => Bitcoin::Crypto::Transaction::Output->new(
				value => 5000,
				locking_script => [address => $priv->get_public_key->get_taproot_address],
			),
		},
	);

	my $ex = dies { $psbt->finalize };
	isa_ok $ex, 'Bitcoin::Crypto::Exception::PSBT';
	like $ex, qr{unable to finalize all inputs}, 'exception ok';
};

subtest 'should do nothing when calling sign twice' => sub {
	my $psbt = build_psbt(
		[[$fake_txid, 0]],
		@fields,
		{
			type => 'PSBT_IN_WITNESS_UTXO',
			index => 0,
			value => Bitcoin::Crypto::Transaction::Output->new(
				value => 10_000,
				locking_script => [address => $priv->get_public_key->get_segwit_address],
			),
		},
	);

	is $psbt->sign($priv), 1, 'an input was signed';
	is $psbt->sign($priv), 0, 'no inputs signed a second time';

	$psbt->finalize;
	is $psbt->sign($priv), 0, 'no inputs signed after finalization';
};

subtest 'should do nothing when calling sign twice (P2TR key path)' => sub {
	my $psbt = build_psbt(
		[[$fake_txid, 0]],
		@fields,
		{
			type => 'PSBT_IN_WITNESS_UTXO',
			index => 0,
			value => Bitcoin::Crypto::Transaction::Output->new(
				value => 5000,
				locking_script => [address => $priv->get_public_key->get_taproot_address],
			),
		},
	);

	is $psbt->sign($priv), 1, 'an input was signed';
	is $psbt->sign($priv), 0, 'no inputs signed a second time';
};

subtest 'should do nothing when calling sign twice (P2TR script path)' => sub {
	my $tree = btc_script_tree->new(
		tree => [
			[
				{
					id => 'test',
					script => btc_tapscript->new
						->push($priv->get_taproot_output_key->get_public_key->get_xonly_key)
						->add('OP_CHECKSIG')
						->add('OP_1')
						->add('OP_NUMEQUAL'),
					leaf_version => TAPSCRIPT_LEAF_VERSION,
				},
				{
					script => btc_tapscript->new->add('OP_1'),
					leaf_version => TAPSCRIPT_LEAF_VERSION,
				}
			],
			{
				script => btc_tapscript->new->add('OP_1'),
				leaf_version => TAPSCRIPT_LEAF_VERSION,
			}
		]
	);

	my $psbt = build_psbt(
		[[$fake_txid, 0]],
		@fields,
		{
			type => 'PSBT_IN_WITNESS_UTXO',
			index => 0,
			value => Bitcoin::Crypto::Transaction::Output->new(
				value => 10000,
				locking_script => [address => $priv3->get_public_key->get_taproot_address($tree)],
			),
		},
		{
			type => 'PSBT_IN_TAP_LEAF_SCRIPT',
			index => 0,
			key => $tree->get_control_block('test', $priv3->get_public_key),
			value => $tree->get_leaf('test'),
		},
	);

	is $psbt->sign($priv), 1, 'an input was signed';
	is $psbt->sign($priv), 0, 'no inputs signed a second time';
};

subtest 'should combine two PSBTs' => sub {
	my $psbt1 = build_psbt(
		[[$fake_txid, 0]],
		@fields,
		{
			type => 'PSBT_IN_WITNESS_UTXO',
			index => 0,
			value => Bitcoin::Crypto::Transaction::Output->new(
				value => 10_000,
				locking_script => [address => $priv->get_public_key->get_segwit_address],
			),
		},
	);

	my $psbt2 = build_psbt(
		[[$fake_txid, 0]],
		@fields,
		{
			type => 'PSBT_IN_SIGHASH_TYPE',
			index => 0,
			value => SIGHASH_ALL | SIGHASH_ANYONECANPAY,
		},
	);

	my $combined = $psbt1->combine($psbt2);
	ok $combined != $psbt1 && $combined != $psbt2, 'new psbt created';

	my @fields = $combined->list_fields;
	is [map { [$_->[0]->name, $_->[1]] } @fields],
		[
			['PSBT_GLOBAL_INPUT_COUNT', undef],
			['PSBT_GLOBAL_VERSION', undef],
			['PSBT_GLOBAL_TX_VERSION', undef],
			['PSBT_GLOBAL_OUTPUT_COUNT', undef],
			['PSBT_GLOBAL_TX_MODIFIABLE', undef],
			['PSBT_IN_PREVIOUS_TXID', 0],
			['PSBT_IN_OUTPUT_INDEX', 0],
			['PSBT_IN_WITNESS_UTXO', 0],
			['PSBT_IN_SIGHASH_TYPE', 0],
			['PSBT_OUT_AMOUNT', 0],
			['PSBT_OUT_SCRIPT', 0],
		],
		'fields ok';

	my $utxo_value = $combined->get_field('PSBT_IN_WITNESS_UTXO', 0)->value;
	is $utxo_value->locking_script->get_address, $priv->get_public_key->get_segwit_address,
		'PSBT_IN_WITNESS_UTXO ok';

	my $sighash_value = $combined->get_field('PSBT_IN_SIGHASH_TYPE', 0)->value;
	is $sighash_value, SIGHASH_ALL | SIGHASH_ANYONECANPAY, 'PSBT_IN_SIGHASH_TYPE ok';
};

subtest 'should resolve conflicts in PSBT_GLOBAL_TX_MODIFIABLE' => sub {
	my $psbt1 = build_psbt(
		[[$fake_txid, 0]],
		@fields[0 .. $#fields - 1],
		{
			type => 'PSBT_GLOBAL_TX_MODIFIABLE',
			value => {
				inputs_modifiable => !!1,
				outputs_modifiable => !!0,
				has_sighash_single => !!1,
			},
		},
	);

	my $psbt2 = build_psbt(
		[[$fake_txid, 0]],
		@fields[0 .. $#fields - 1],
		{
			type => 'PSBT_GLOBAL_TX_MODIFIABLE',
			value => {
				inputs_modifiable => !!0,
				outputs_modifiable => !!1,
				has_sighash_single => !!1,
			},
		},
	);

	my $combined = $psbt1->combine($psbt2);
	my $modifiable = $combined->get_field('PSBT_GLOBAL_TX_MODIFIABLE')->value;
	is $modifiable, {
		raw_value => 4,
		inputs_modifiable => !!0,
		outputs_modifiable => !!0,
		has_sighash_single => !!1,
		},
		'modifiable value ok';
};

subtest 'should correctly handle non-existing PSBT_GLOBAL_TX_MODIFIABLE' => sub {
	my $psbt1 = build_psbt(
		[[$fake_txid, 0]],
		@fields[0 .. $#fields - 1],
	);

	my $psbt2 = build_psbt(
		[[$fake_txid, 0]],
		@fields[0 .. $#fields - 1],
		{
			type => 'PSBT_GLOBAL_TX_MODIFIABLE',
			value => {
				inputs_modifiable => !!1,
				outputs_modifiable => !!1,
				has_sighash_single => !!1,
			},
		},
	);

	my $combined = $psbt1->combine($psbt2);
	my $modifiable = $combined->get_field('PSBT_GLOBAL_TX_MODIFIABLE')->value;
	is $modifiable, {
		raw_value => 4,
		inputs_modifiable => !!0,
		outputs_modifiable => !!0,
		has_sighash_single => !!1,
		},
		'modifiable value ok';
};

subtest 'should make a pick when encountering a conflict' => sub {
	my $psbt1 = build_psbt(
		[[$fake_txid, 0]],
		@fields[0 .. $#fields - 1],
		{
			type => 'PSBT_IN_PARTIAL_SIG',
			index => 0,
			key => $priv->get_public_key,
			value => $priv->sign_message('aoeu'),
		},
	);

	my $psbt2 = build_psbt(
		[[$fake_txid, 0]],
		@fields[0 .. $#fields - 1],
		{
			type => 'PSBT_IN_PARTIAL_SIG',
			index => 0,
			key => $priv->get_public_key,
			value => $priv->sign_message('asdf'),
		},
	);

	my $combined = $psbt1->combine($psbt2);
	my $partial_sig = $combined->get_field('PSBT_IN_PARTIAL_SIG', 0)->value;
	is $partial_sig, $priv->sign_message('aoeu'), 'picked first value ok';
};

subtest 'should not make the PSBT modifiable with lacking modifiable flag on sign' => sub {
	my $psbt = build_psbt(
		[[$fake_txid, 0]],
		@fields[0 .. $#fields - 1],
		{
			type => 'PSBT_IN_WITNESS_UTXO',
			index => 0,
			value => Bitcoin::Crypto::Transaction::Output->new(
				value => 10_000,
				locking_script => [address => $priv->get_public_key->get_segwit_address],
			),
		},
		{
			type => 'PSBT_IN_SIGHASH_TYPE',
			index => 0,
			value => SIGHASH_NONE | SIGHASH_ANYONECANPAY,
		},
	);

	is $psbt->sign($priv), 1, 'an input was signed';

	# even though the sighash is NONE | ANYONECANPAY, we check for SIGHASH_ALL,
	# because the PSBT has no modifiable flags, so it should be treated as not
	# modifiable and no sighash_single
	check_modifiable($psbt, SIGHASH_ALL);
};

subtest 'should allow combining PSBTs via static method call' => sub {
	my $psbt1 = build_psbt(
		[[$fake_txid, 0]],
		@fields,
	);

	my $psbt2 = build_psbt(
		[[$fake_txid, 0]],
		@fields,
	);

	ok lives { btc_psbt->combine($psbt1, $psbt2) }, 'combining ok';
};

done_testing;

sub build_psbt
{
	my $inputs = shift;
	my $psbt = btc_psbt->new;

	$psbt->add_field(
		type => 'PSBT_GLOBAL_INPUT_COUNT',
		value => scalar @$inputs,
	);

	foreach my $input_index (0 .. $#$inputs) {
		my ($txid, $output_index) = @{$inputs->[$input_index]};

		$psbt->add_field(
			type => 'PSBT_IN_PREVIOUS_TXID',
			index => $input_index,
			value => $txid,
		);

		$psbt->add_field(
			type => 'PSBT_IN_OUTPUT_INDEX',
			index => $input_index,
			value => $output_index,
		);
	}

	foreach my $field (@_) {
		$psbt->add_field(%$field);
	}

	return $psbt;
}

sub check_modifiable
{
	my ($psbt, $sighash) = @_;
	$sighash //= SIGHASH_ALL;

	my %expected = (
		inputs_modifiable => !!($sighash & SIGHASH_ANYONECANPAY),
		outputs_modifiable => ($sighash & 31) == SIGHASH_NONE,
		has_sighash_single => ($sighash & 31) == SIGHASH_SINGLE,
	);

	$expected{raw_value} =
		($expected{inputs_modifiable} ? 0x01 : 0)
		| ($expected{outputs_modifiable} ? 0x02 : 0)
		| ($expected{has_sighash_single} ? 0x04 : 0)
		;

	my $modifiable = $psbt->get_all_fields('PSBT_GLOBAL_TX_MODIFIABLE');
	my $value = $modifiable ? $modifiable->value : undef;

	is $value, \%expected, 'PSBT_GLOBAL_TX_MODIFIABLE status ok';
}

