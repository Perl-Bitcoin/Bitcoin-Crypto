package Bitcoin::Crypto::Script::Recognition;

use v5.14;
use warnings;

use Mooish::Base -standard;

use Bitcoin::Crypto::Helpers qw(standard_push);
use Bitcoin::Crypto::Script::Runner;

has param 'type' => (
	default => undef,
);

# one or more, depending on the script type
has param 'public_key' => (
	default => undef,
);

has param 'segwit_version' => (
	default => undef,
);

has param 'required_sigs' => (
	default => undef,
);

use constant {
	KIND_OPCODE => 1,
	KIND_NUMBER => 2,
	KIND_DATA => 3,
	KIND_REPEATED => 4,
	KIND_CHECK => 5,
};

sub _blueprints
{
	my ($class) = @_;

	state $blueprints = {};
	return $blueprints->{$class} //= $class->_build_blueprints;
}

sub _build_blueprints
{
	# blueprints for standard transaction types
	# constant size script types should be placed first so they are thrown away sooner
	# more common script types should be placed first so they can be found faster
	my @blueprints = (
		[
			'P2TR',
			[KIND_NUMBER, 'segwit_version', 1],
			[KIND_DATA, 'public_key', 32],
			sub {
				$_[0]->{vars}{required_sigs} = 1;
			}
		],

		[
			'P2WPKH',
			[KIND_NUMBER, 'segwit_version', 0],
			[KIND_DATA, 'public_key', 20],
			sub {
				$_[0]->{vars}{required_sigs} = 1;
			}
		],

		[
			'P2WSH',
			[KIND_NUMBER, 'segwit_version', 0],
			[KIND_DATA, 'public_key', 32],
		],

		[
			'P2PKH',
			'OP_DUP',
			'OP_HASH160',
			[KIND_DATA, 'public_key', 20],
			'OP_EQUALVERIFY',
			'OP_CHECKSIG',
			sub {
				$_[0]->{vars}{required_sigs} = 1;
			}
		],

		[
			'P2SH',
			'OP_HASH160',
			[KIND_DATA, 'public_key', 20],
			'OP_EQUAL',
		],

		[
			'P2PK',
			[KIND_DATA, 'public_key', 33, 65],
			'OP_CHECKSIG',
			sub {
				$_[0]->{vars}{required_sigs} = 1;
			}
		],

		[
			'UNKNOWN_SEGWIT',
			[KIND_NUMBER, 'segwit_version', 0 .. 16],
			[KIND_DATA, 'public_key', 2 .. 40],
		],

		[
			'NULLDATA',
			'OP_RETURN',
			[KIND_DATA, 'public_key', 1 .. 80],
		],

		[
			'P2MS',
			[KIND_NUMBER, 'required_sigs', 0 .. 20],
			[
				KIND_REPEATED,
				[KIND_DATA, 'public_keys', 33, 65],
			],
			[KIND_NUMBER, 'pubkeys_number', 0 .. 20],
			sub {
				$_[0]->{vars}{public_keys} //= [];
				$_[0]->{vars}{pubkeys_number} == @{$_[0]->{vars}{public_keys}}
					&& $_[0]->{vars}{pubkeys_number} >= $_[0]->{vars}{required_sigs};
			},
			'OP_CHECKMULTISIG',
		],

		[
			['TAPSCRIPT_MULTISIG', 'Bitcoin::Crypto::Tapscript'],
			[KIND_DATA, 'first_public_key', 32],
			'OP_CHECKSIG',
			[
				KIND_REPEATED,
				[KIND_DATA, 'public_keys', 32],
				'OP_CHECKSIGADD',
			],
			[KIND_NUMBER, 'required_sigs', 0 .. 100],    # arbitrary max number of signatures
			'OP_NUMEQUAL',
			sub {
				$_[0]->{vars}{public_keys} //= [];
				unshift @{$_[0]->{vars}{public_keys}}, $_[0]->{vars}{first_public_key};
				@{$_[0]->{vars}{public_keys}} >= $_[0]->{vars}{required_sigs};
			},
		],
	);

	my $in_repeat_group;
	my $opcode_class;
	my $preprocess_parts;
	$preprocess_parts = sub {
		my @parts = @_;

		foreach my $part (@parts) {
			if (ref $part eq 'ARRAY') {
				my ($kind, @vars) = @$part;

				if ($kind == KIND_DATA || $kind == KIND_NUMBER) {
					my $name = shift @vars;

					@vars = map { Bitcoin::Crypto::Script::Runner->from_int($_) } @vars
						if $kind == KIND_NUMBER;

					my %lookup = map { $_ => !!1 } @vars;
					$part = [$kind, $name, \%lookup, !!$in_repeat_group];
				}
				elsif ($kind == KIND_REPEATED) {
					my $old_repeat_group = $in_repeat_group;
					$in_repeat_group = !!1;
					$part = [$kind, [$preprocess_parts->(@vars)]];
					$in_repeat_group = $old_repeat_group;
				}
				else {
					die "invalid blueprint kind: $kind";
				}
			}
			elsif (ref $part eq 'CODE') {
				$part = [KIND_CHECK, $part];
			}
			else {
				my $opcode = $opcode_class->get_opcode_by_name($part);
				$part = [KIND_OPCODE, $opcode->code];
			}
		}

		return @parts;
	};

	# pre-process blueprints for faster execution
	foreach my $variant (@blueprints) {
		my ($type, @parts) = @$variant;
		my $script_class;

		if (ref $type eq 'ARRAY') {
			($type, $script_class) = @{$type};
		}
		else {
			$script_class = "Bitcoin::Crypto::Script";
		}

		# NOTE: script class will most likely use recognition at compile time.
		# Require it at runtime to avoid dependency loop. String eval is safe
		# here because we only accept predefined data from this script
		eval "require $script_class";
		die $@ if $@;

		$opcode_class = $script_class->opcode_class;
		$variant = [$type, $script_class, [$preprocess_parts->(@parts)]];
	}

	return \@blueprints;
}

sub _check_blueprint_segment
{
	my ($ops, $parts, $state) = @_;

	foreach my $part (@{$parts}) {
		my ($kind, @args) = @{$part};

		if ($kind == KIND_OPCODE || $kind == KIND_DATA || $kind == KIND_NUMBER) {
			my $op_data = $ops->[$state->{pos}];
			return 0 unless $op_data;

			if ($kind == KIND_OPCODE) {
				return 0 unless $args[0] == $op_data->[0]->code;
			}
			else {
				return 0 unless $op_data->[0]->pushop;
				return 0 unless standard_push($op_data->[0]->name, $op_data->[2]);

				my ($name, $lookup, $in_repeat_group) = @args;
				my $value;

				if ($kind == KIND_DATA) {
					return 0 unless $lookup->{length $op_data->[2]};

					$value = $op_data->[2];
				}
				elsif ($kind == KIND_NUMBER) {
					return 0 unless $lookup->{$op_data->[2]};

					# numify bigint on 32 bit arch
					$value = '' . Bitcoin::Crypto::Script::Runner->to_int($op_data->[2]);
				}

				if ($in_repeat_group) {
					push @{$state->{vars}{$name}}, $value;
				}
				else {
					$state->{vars}{$name} = $value;
				}
			}

			$state->{pos} += 1;
		}
		elsif ($kind == KIND_REPEATED) {
			while (1) {

				# state copy avoids having temporary data stored inside
				# state if repeated part fails, as well as rewinding the
				# position to the last one which was valid
				my %state_cpy = %{$state};
				last unless _check_blueprint_segment($ops, $args[0], \%state_cpy);

				# commit state copy back into state (since matching succeded)
				%{$state} = %state_cpy;
			}
		}
		elsif ($kind == KIND_CHECK) {
			return 0 unless $args[0]->($state);
		}
	}

	return 1;
}

sub check
{
	my ($class, $script) = @_;

	my $compiler = $script->_compiler;
	if (!$compiler->has_errors) {
		my $ops = $compiler->operations;

		foreach my $blueprint (@{$class->_blueprints}) {
			my %state = (
				pos => 0,
				vars => {},
			);

			next unless $script->isa($blueprint->[1]);
			next unless _check_blueprint_segment($ops, $blueprint->[2], \%state);
			next unless $state{pos} == @{$ops};

			return $class->new(
				type => $blueprint->[0],
				public_key => $state{vars}{public_keys} // $state{vars}{public_key},
				segwit_version => $state{vars}{segwit_version},
				required_sigs => $state{vars}{required_sigs},
			);
		}
	}

	# unknown
	return $class->new;
}

1;

