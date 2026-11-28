use Test2::V0;
use Bitcoin::Crypto qw(btc_script);
use Bitcoin::Crypto::Util qw(to_format);

my @cases = (
	[
		'P2PK',
		[
			hex =>
				'410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac'
		],
		1,
		undef,
		'0411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3',
	],

	[
		'P2PK',
		[hex => '2102394fde5115357067c1d728210fc43aa1573ed52522b6f6d560fe29f1d0d1967cac'],
		1,
		undef,
		'02394fde5115357067c1d728210fc43aa1573ed52522b6f6d560fe29f1d0d1967c',
	],

	[
		'P2PKH',
		[hex => '76a9142099fe62b65c69928ffef486987f8216fd68f9c488ac'],
		1,
		'13yP6os5sLmhNNxzeBimEG3Tmw1ZEFfLxF',
	],

	[
		'P2SH',
		[hex => 'a9149a8f9842b219cf5a54dfd389593b6a3dfe838a2687'],
		undef,
		'3FnG1E1BboAziPTu9yNne5zHdTMPhBKm3K',
	],

	[
		'P2MS',
		[
			hex =>
				'532102002a57268073cbc5472d35d8f8fae2c52825241592f53e53ae516913d8c82bd121026c1061b95ccfc52594c9b376382e2f0240a523b3b1dc5db6a9cdd9730a4a0c2121029e8c3ae6c0516df4075089ab9475c9335985569ac0f3b9f1a4b0d946785937cd2102bf0faf4d948a56a6d78d1b87c6a62c9172005409da2f44f9ff6267dfde3cfd482103ba7c7d7b8d2379de450441445c30a638c555305cbe044abb88f10643d9621bf055ae'
		],
		3,
		undef,
		[
			'02002a57268073cbc5472d35d8f8fae2c52825241592f53e53ae516913d8c82bd1',
			'026c1061b95ccfc52594c9b376382e2f0240a523b3b1dc5db6a9cdd9730a4a0c21',
			'029e8c3ae6c0516df4075089ab9475c9335985569ac0f3b9f1a4b0d946785937cd',
			'02bf0faf4d948a56a6d78d1b87c6a62c9172005409da2f44f9ff6267dfde3cfd48',
			'03ba7c7d7b8d2379de450441445c30a638c555305cbe044abb88f10643d9621bf0',
		],
	],

	# P2MS, but zero keys and signatures
	[
		'P2MS',
		[
			hex =>
				'0000ae'
		],
		0,
		undef,
		[],
	],

	# P2MS, but contains a non-strict encoded uncompressed key (starting with 06)
	[
		'P2MS',
		[
			hex =>
				'51410611db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a351ae'
		],
		1,
		undef,
		[
			'0611db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3',
		]
	],

	[
		'P2WPKH',
		[hex => '00145f011e3cfa337698e7fe4502143eb6ada0b5a3d1'],
		1,
		'bc1qtuq3u086xdmf3el7g5ppg04k4ksttg736fqhyd',
	],

	[
		'P2WSH',
		[hex => '0020e5c7c00d174631d2d1e365d6347b016fb87b6a0c08902d8e443989cb771fa7ec'],
		undef,
		'bc1quhruqrghgcca950rvhtrg7cpd7u8k6svpzgzmrjy8xyukacl5lkq0r8l2d',
	],

	[
		'P2TR',
		[hex => '5120ab0271db7bcba922e74a05051a00c250b4e79a893908e16c61b153cb2a7a45c9'],
		1,
		'bc1p4vp8rkmmew5j9e62q5z35qxz2z6w0x5f8yywzmrpk9fuk2n6ghys53l328',
	],

	[
		'NULLDATA',
		[hex => '6a0b68656c6c6f20776f726c64'],
		undef,
		'"' . pack('H*', '68656c6c6f20776f726c64') . '"',
	],

	[
		'NULLDATA',
		[
			hex =>
				'6a4c504d454d4f5f35363738395f3132333435363738395f3132333435363738395f3132333435363738395f3132333435363738395f3132333435363738395f3132333435363738395f313233343536373839'
		],
		undef,
		'"'
			. pack(
				'H*',
				'4d454d4f5f35363738395f3132333435363738395f3132333435363738395f3132333435363738395f3132333435363738395f3132333435363738395f3132333435363738395f313233343536373839'
			)
			. '"',
	],

	[
		'UNKNOWN_SEGWIT',
		[hex => '5f022233'],
		undef,
		'bc10ygesggvrdt',
	],

	# P2PKH, but OP_CHECKSIG is duplicated
	[
		undef,
		[hex => '76a9142099fe62b65c69928ffef486987f8216fd68f9c488acac']
	],

	# P2MS, but no signatures number
	[
		undef,
		[hex => '00ae']
	],

	# P2MS, but more signatures than pubkeys
	[
		undef,
		[hex => '0100ae']
	],

	# unknown segwit, too short
	[
		undef,
		[hex => '5f0122']
	],

	# bad push, past the end of script
	[
		undef,
		[hex => '0f0001'],
	],

	# OP_VERIF in script after OP_RETURN
	[
		undef,
		[hex => '6a66050102030405'],
	],

	# P2WPKH, but non-standard push
	[
		undef,
		[hex => '004c145f011e3cfa337698e7fe4502143eb6ada0b5a3d1'],
	],

	# P2WPKH, but prepended by 22 byte push, like compat program
	[
		undef,
		[hex => '1600145f011e3cfa337698e7fe4502143eb6ada0b5a3d1'],
	],

	# P2TR, but push past end of the script (1 missing byte)
	[
		undef,
		[hex => '5120ab0271db7bcba922e74a05051a00c250b4e79a893908e16c61b153cb2a7a45'],
	]
);

my $case_num = 0;
foreach my $case (@cases) {
	my ($type, $raw_script, $sigs, $address, $raw_address) = @$case;
	my $type_str = $type // 'no type';

	subtest "testing case $case_num ($type_str)" => sub {

		subtest "testing script type guessing" => sub {
			my $script = btc_script->from_serialized($raw_script);

			my $got_type = $script->type // 'no type';
			is !!$script->has_type, !!$type, 'has_type ok';
			is $got_type, $type_str, 'type ok';
		};

		subtest "testing address" => sub {
			my $script = btc_script->from_serialized($raw_script);

			is $script->required_sigs, $sigs, 'required_sigs ok';

			if (defined $address) {
				is $script->get_address, $address, 'address ok';
			}
			else {
				ok !defined $script->get_address, 'address ok';
			}

			if (defined $raw_address) {
				my $to_compare = ref $raw_address eq 'ARRAY'
					? [map { to_format [hex => $_] } @{$script->get_raw_address}]
					: to_format [hex => $script->get_raw_address]
					;

				is $to_compare, $raw_address, 'raw_address ok';
			}
		};
	};

	++$case_num;
}

done_testing;

