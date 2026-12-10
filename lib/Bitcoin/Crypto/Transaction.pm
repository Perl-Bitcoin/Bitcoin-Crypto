package Bitcoin::Crypto::Transaction;

use v5.14;
use warnings;

use Mooish::Base -standard;
use Types::Common -sigs;
use Scalar::Util qw(blessed);
use Carp qw(carp);
use List::Util qw(any uniqstr);
use Feature::Compat::Try;

use Bitcoin::Crypto qw(btc_pub btc_script btc_tapscript btc_script_tree btc_utxo);
use Bitcoin::Crypto::Constants qw(:script :transaction :coin);
use Bitcoin::Crypto::Exception;
use Bitcoin::Crypto::Transaction::Input;
use Bitcoin::Crypto::Transaction::Output;
use Bitcoin::Crypto::Transaction::Digest;
use Bitcoin::Crypto::Util::Internal qw(pack_compactsize unpack_compactsize hash256 to_format lift_x has_even_y);
use Bitcoin::Crypto::Helpers qw(die_no_trace);
use Bitcoin::Crypto::Types -types;
use Bitcoin::Crypto::Script::Common;
use Bitcoin::Crypto::Script::Tree;
use Bitcoin::Crypto::Transaction::ControlBlock;
use Bitcoin::Crypto::Transaction::Flags;
use Bitcoin::Crypto::Transaction::Signer;

has param 'version' => (
	isa => IntMaxBits [32],
	default => 1,
);

has option 'block' => (
	isa => InstanceOf ['Bitcoin::Crypto::Block'],
	weak_ref => 1,
	writer => 1,
);

has field 'inputs' => (
	isa => ArrayRef [InstanceOf ['Bitcoin::Crypto::Transaction::Input']],
	default => sub { [] },
);

has field 'outputs' => (
	isa => ArrayRef [InstanceOf ['Bitcoin::Crypto::Transaction::Output']],
	default => sub { [] },
);

has param 'locktime' => (
	isa => IntMaxBits [32],
	default => 0,
);

# used to mark whether the transaction was serialized with witness data, even
# if no actual witness data was present (it was empty)
has param 'had_witness_flag' => (
	isa => Bool,
	default => !!0,
);

has field '_digest_object' => (
	isa => InstanceOf ['Bitcoin::Crypto::Transaction::Digest'],
	lazy => sub {
		Bitcoin::Crypto::Transaction::Digest->new(transaction => shift);
	},
	clearer => -public,
);

with qw(
	Bitcoin::Crypto::Role::ShallowClone
);

after _cloned => sub {
	shift->clear_digest_object;
};

sub add_input
{
	my ($self, @data) = @_;

	my $input;
	if (@data == 1) {
		$input = $data[0];

		Bitcoin::Crypto::Exception::Transaction->raise(
			'expected an input object'
		) unless blessed $input && $input->isa('Bitcoin::Crypto::Transaction::Input');
	}
	else {
		$input = Bitcoin::Crypto::Transaction::Input->new(@data);
	}

	push @{$self->inputs}, $input;
	$self->clear_digest_object;
	return $self;
}

sub add_output
{
	my ($self, @data) = @_;

	my $output;
	if (@data == 1) {
		$output = $data[0];

		Bitcoin::Crypto::Exception::Transaction->raise(
			'expected an output object'
		) unless blessed $output && $output->isa('Bitcoin::Crypto::Transaction::Output');
	}
	else {
		$output = Bitcoin::Crypto::Transaction::Output->new(@data);
	}

	push @{$self->outputs}, $output;
	$self->clear_digest_object;
	return $self;
}

signature_for to_serialized => (
	method => !!1,
	named => [
		witness => Bool,
		{default => 1},
	],
	bless => !!0,
);

sub to_serialized
{
	my ($self, $args) = @_;

	my $inputs = $self->inputs;
	my $outputs = $self->outputs;

	# NOTE: this avoids the bug where segwit flag 0x0001 may get recognized
	# from a transaction with no witness data, but zero inputs. We can't simply
	# disallow empty transactions, as some code may use them. The middle ground
	# is to disallow transactions that may trigger this problem - 0 inputs, and
	# >0 outputs. More broad criteria (>0 outputs rather than 1 output) will
	# help users to spot the problem sooner
	Bitcoin::Crypto::Exception::Transaction->raise(
		'cannot serialize a transaction with zero inputs and non-zero outputs'
	) if @{$inputs} == 0 && @{$outputs} > 0;

	my $with_witness = $args->{witness}
		&& ($self->had_witness_flag || any { $_->has_witness } @{$inputs});

	# transaction should be serialized as follows:
	# - version, 4 bytes
	# - number of inputs, 1-9 bytes
	# - serialized inputs
	# - number of outputs, 1-9 bytes
	# - serialized outputs
	# - lock time, 4 bytes

	# segwit transaction should be serialized as follows:
	# - version, 4 bytes
	# - 0x0001, if witness data is present
	# - number of inputs, 1-9 bytes
	# - serialized inputs
	# - number of outputs, 1-9 bytes
	# - serialized outputs
	# - witness data
	# - lock time, 4 bytes

	my $serialized = pack 'V', $self->version;
	$serialized .= pack 'n', 0x0001 if $with_witness;

	# Process inputs
	$serialized .= pack_compactsize(scalar @{$inputs});
	$serialized .= join '', map { $_->to_serialized } @{$inputs};

	# Process outputs
	$serialized .= pack_compactsize(scalar @{$outputs});
	$serialized .= join '', map { $_->to_serialized } @{$outputs};

	$serialized .= join '', map { $_->serialized_witness } @{$inputs}
		if $with_witness;

	$serialized .= pack 'V', $self->locktime;

	return $serialized;
}

signature_for from_serialized => (
	method => !!1,
	head => [ByteStr],
	named => [
		pos => Maybe [ScalarRef [PositiveOrZeroInt]],
		{default => undef},
	],
	bless => !!0,
);

sub from_serialized
{
	my ($class, $serialized, $args) = @_;
	my $partial = !!$args->{pos};
	my $pos = $partial ? ${$args->{pos}} : 0;

	# optimization - no need to keep checking bytestrings on every level. It
	# has already been checked.
	local $Bitcoin::Crypto::Types::CHECK_BYTESTRINGS = !!0;

	Bitcoin::Crypto::Exception::Transaction->raise(
		'cannot deserialize transaction: no data in stream'
	) if $pos + 6 > length $serialized;

	my ($version, $witness_flag) = unpack "\@$pos Vn", $serialized;
	$pos += 6;

	# back off if no witness equal to 0x0001
	if ($witness_flag != 0x0001) {
		$pos -= 2;
		$witness_flag = 0;
	}

	my $input_count = unpack_compactsize $serialized, \$pos;
	my @inputs;
	for (1 .. $input_count) {
		push @inputs, Bitcoin::Crypto::Transaction::Input->from_serialized(
			$serialized, pos => \$pos
		);
	}

	my $output_count = unpack_compactsize $serialized, \$pos;
	my @outputs;
	for (1 .. $output_count) {
		push @outputs, Bitcoin::Crypto::Transaction::Output->from_serialized(
			$serialized, pos => \$pos
		);
	}

	if ($witness_flag) {
		foreach my $input (@inputs) {
			$input->set_serialized_witness($serialized, pos => \$pos);
		}
	}

	Bitcoin::Crypto::Exception::Transaction->raise(
		'cannot deserialize transaction: locktime data is corrupted'
	) if $pos + 4 > length $serialized;

	my $locktime = unpack "\@$pos V", $serialized;
	$pos += 4;

	Bitcoin::Crypto::Exception::Transaction->raise(
		'serialized transaction data is corrupted'
	) if !$partial && $pos != length $serialized;

	${$args->{pos}} = $pos
		if $partial;

	my $tx = $class->new(
		version => $version,
		locktime => $locktime,
		had_witness_flag => $witness_flag,
	);

	@{$tx->inputs} = @inputs;
	@{$tx->outputs} = @outputs;

	return $tx;
}

signature_for get_hash => (
	method => !!1,
	named => [
		witness => Bool,
		{default => 0},
	],
	bless => !!0,
);

sub get_hash
{
	my ($self, $args) = @_;

	return scalar reverse hash256($self->to_serialized(%$args));
}

sub txid
{
	my ($self) = @_;

	return $self->get_hash(witness => 0);
}

sub wtxid
{
	my ($self) = @_;

	return $self->get_hash(witness => 1);
}

sub get_digest
{
	my ($self, %params) = @_;

	return $self->get_digest_object(%params)->get_digest;
}

sub get_digest_object
{
	my ($self, %params) = @_;

	my $digest = $self->_digest_object;
	$digest->set_config(\%params);
	return $digest;
}

sub fee
{
	my ($self, $require_value) = @_;

	my $value = 0;

	try {
		foreach my $input (@{$self->inputs}) {
			$value += $input->utxo->output->value;
		}
	}
	catch ($e) {

		# utxos are unregistered - cannot calculate
		die $e if $require_value;
		return undef;
	}

	foreach my $output (@{$self->outputs}) {
		$value -= $output->value;
	}

	return $value;
}

sub fee_rate
{
	my ($self) = @_;

	my $fee = $self->fee;
	return undef unless defined $fee;

	# assume $fee will be small enough to be numified from BigInt on 32 bit.
	# This may be false, but we do not focus on 32 bit support
	my $size = $self->virtual_size;
	return "$fee" / $size;
}

sub set_rbf
{
	my ($self) = @_;

	# rules according to BIP125
	# https://github.com/bitcoin/bips/blob/master/bip-0125.mediawiki
	if (!$self->has_rbf) {
		my $input = $self->inputs->[0];

		Bitcoin::Crypto::Exception::Transaction->raise(
			'set_rbf can only be called on a transaction with at least one input'
		) unless defined $input;

		$input->set_sequence_no(RBF_SEQUENCE_NO_THRESHOLD);
		$self->clear_digest_object;
	}

	return $self;
}

sub has_rbf
{
	my ($self) = @_;

	foreach my $input (@{$self->inputs}) {
		return !!1
			if $input->sequence_no <= RBF_SEQUENCE_NO_THRESHOLD;
	}

	return !!0;
}

sub virtual_size
{
	my ($self) = @_;

	my $base = length $self->to_serialized(witness => 0);
	my $with_witness = length $self->to_serialized;
	my $witness = $with_witness - $base;

	return $base + $witness / 4;
}

sub weight
{
	my ($self) = @_;

	my $base = length $self->to_serialized(witness => 0);
	my $with_witness = length $self->to_serialized;
	my $witness = $with_witness - $base;

	return $base * 4 + $witness;
}

sub update_utxos
{
	my ($self) = @_;

	foreach my $input (@{$self->inputs}) {
		$input->utxo->unregister if $input->utxo_registered;
	}

	foreach my $output_index (0 .. $#{$self->outputs}) {
		my $output = $self->outputs->[$output_index];

		btc_utxo->new(
			txid => $self->get_hash,
			output_index => $output_index,
			output => $output,
			($self->has_block ? (block => $self->block) : ()),
		)->register;
	}

	return $self;
}

sub is_coinbase
{
	my ($self) = @_;
	my $inputs = $self->inputs;

	return !!0 unless @{$inputs} == 1;

	my $null_prevout = NULL_UTXO;
	my $utxo_prevout = $inputs->[0]->utxo_location;
	return $null_prevout->[0] eq $utxo_prevout->[0] && $null_prevout->[1] == $utxo_prevout->[1];
}

sub _verify_script_default
{
	my ($self, $input, $script_runner) = @_;
	my $locking_script = $input->utxo->output->locking_script;

	my $is_p2sh = $script_runner->flags->p2sh && ($locking_script->type // '') eq 'P2SH';
	my $is_pushes_only = $is_p2sh || $script_runner->flags->signature_pushes_only;

	Bitcoin::Crypto::Exception::TransactionScript->raise(
		'signature script must only contain push opcodes'
	) if $is_pushes_only && !$input->signature_script->is_pushes_only;

	# execute input to get initial stack
	$script_runner->execute($input->signature_script);
	my @stack = @{$script_runner->stack};

	# execute previous output
	Bitcoin::Crypto::Exception::TransactionScript->trap_into(
		sub {
			$script_runner->execute($locking_script, \@stack);
			die_no_trace 'execution yielded failure'
				unless $script_runner->success;
		},
		'locking script'
	);

	if ($is_p2sh) {
		my $redeem_script = btc_script->from_serialized(pop @stack);

		if ($script_runner->flags->segwit && $redeem_script->is_native_segwit) {
			Bitcoin::Crypto::Exception::TransactionScript->raise(
				'bad compat segwit script'
			) if @stack;

			$self->_verify_script_segwit($input, $script_runner, $redeem_script);
		}
		else {
			Bitcoin::Crypto::Exception::TransactionScript->trap_into(
				sub {
					$script_runner->execute($redeem_script, \@stack);
					die_no_trace 'execution yielded failure'
						unless $script_runner->success;
				},
				'redeem script'
			);
		}
	}

	return !!1;
}

sub _verify_script_segwit
{
	my ($self, $input, $script_runner, $compat_script) = @_;

	die_no_trace 'signature script is not empty in segwit input'
		unless $compat_script || $input->signature_script->is_empty;

	# use shallow copy of witness as initial stack
	my @stack = @{$input->witness // []};
	my $is_p2sh;

	my $locking_script = $compat_script // $input->utxo->output->locking_script;
	my $hash = substr $locking_script->to_serialized, 2;
	my $actual_locking_script;
	if ($locking_script->type eq 'P2WPKH') {
		$actual_locking_script = Bitcoin::Crypto::Script::Common->new(PKH => $hash);
	}
	elsif ($locking_script->type eq 'P2WSH') {
		$actual_locking_script = Bitcoin::Crypto::Script::Common->new(WSH => $hash);
		$is_p2sh = !!1;
	}
	else {
		# not a known segwit version 0 output

		die_no_trace 'unknown witness v0 program' if $locking_script->segwit_version == 0;
		die_no_trace 'unknown witness program' if $script_runner->flags->known_witness;
		return;
	}

	# execute locking script
	Bitcoin::Crypto::Exception::TransactionScript->trap_into(
		sub {
			$script_runner->execute($actual_locking_script, \@stack);
			die_no_trace 'execution yielded failure'
				unless $script_runner->success;
		},
		'segwit locking script'
	);

	# execute redeem script
	if ($is_p2sh) {
		my $redeem_script = btc_script->from_serialized(pop @stack);

		Bitcoin::Crypto::Exception::TransactionScript->trap_into(
			sub {
				$script_runner->execute($redeem_script, \@stack);
				die_no_trace 'execution yielded failure'
					unless $script_runner->success;
			},
			'segwit redeem script'
		);
	}

	return !!1;
}

sub _verify_script_taproot
{
	my ($self, $input, $script_runner) = @_;
	my $run_script = !!1;

	die_no_trace 'signature script is not empty in taproot input'
		unless $input->signature_script->is_empty;

	die_no_trace 'witness stack has 0 elements'
		unless $input->has_witness;

	# shallow copy of the witness - avoid modifying the transaction
	my @witness_stack = @{$input->witness};
	my $pubkey = $input->utxo->output->locking_script->get_raw_address;

	# consensus rules from https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki#script-validation-rules

	# remove the annex from the witness stack - annex first byte is 0x50
	$script_runner->transaction->set_taproot_annex(pop @witness_stack)
		if @witness_stack >= 2 && (unpack('C', $witness_stack[-1]) // 0) == 0x50;

	my $script;
	if (@witness_stack == 1) {
		$script = Bitcoin::Crypto::Script::Common->new(TR => $pubkey);
	}
	else {
		my $control_block = Bitcoin::Crypto::Transaction::ControlBlock->from_serialized(pop @witness_stack);
		my $raw_script = pop @witness_stack;

		my $leaf_version = $control_block->get_leaf_version;
		if ($leaf_version == TAPSCRIPT_LEAF_VERSION) {
			$script = btc_tapscript->from_serialized($raw_script);
			$script_runner->transaction->set_taproot_ext_flag(1);
		}
		else {
			die_no_trace 'upgradeable taproot leaf version encountered'
				if $script_runner->flags->illegal_upgradeable_taproot;

			# future compatibility - script must succeed
			# https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki#cite_note-12
			$run_script = !!0;
			$script = btc_script->from_serialized($raw_script);
		}

		my $tree = btc_script_tree->from_path(
			{
				id => 'spending script',
				leaf_version => $leaf_version,
				script => $script,
			},
			$control_block->script_blocks
		);

		$script_runner->transaction->set_script_tree($tree);
		$script_runner->transaction->set_leaf_id('spending script');

		my $tweaked = $control_block->public_key->get_taproot_output_key($tree->get_merkle_root);
		my $expected_parity = !has_even_y($tweaked);
		die_no_trace 'invalid public key or control block'
			unless $tweaked->get_xonly_key eq $pubkey
			&& $expected_parity == ($control_block->control_byte & 1);
	}

	# execute script
	# use remaining witness elements as initial stack
	Bitcoin::Crypto::Exception::TransactionScript->trap_into(
		sub {
			$script_runner->transaction->set_sigop_budget(length $input->serialized_witness);
			$script_runner->execute($script, \@witness_stack);
			die_no_trace 'execution yielded failure'
				unless $script_runner->success;
		},
		'taproot script'
	) if $run_script;

	return $run_script;
}

sub verify_script
{
	my ($self, $input_index, $script_runner) = @_;

	# optimization - no need to keep checking bytestrings on every level. All
	# input has already been checked.
	local $Bitcoin::Crypto::Types::CHECK_BYTESTRINGS = !!0;

	$script_runner->clear_stack;
	$script_runner->transaction->_clear;
	$script_runner->transaction->set_input_index($input_index);

	my $input = $self->inputs->[$input_index];
	my $utxo_script = $input->utxo->output->locking_script;
	my $flags = $script_runner->flags;

	# run bitcoin script
	my $procedure = '_verify_script_default';
	if ($flags->taproot && $utxo_script->is_taproot) {
		$procedure = '_verify_script_taproot';
	}
	elsif ($flags->segwit && $utxo_script->is_native_segwit) {
		$procedure = '_verify_script_segwit';
	}

	Bitcoin::Crypto::Exception::TransactionScript->trap_into(
		sub {
			die_no_trace 'witness in non-witness input'
				if $input->has_witness && $flags->segwit && !$input->is_segwit;

			my $scripts_run = $self->$procedure($input, $script_runner);

			die_no_trace 'invalid state after execution'
				if $scripts_run && !$script_runner->check_state;
		},
		"transaction input $input_index verification has failed"
	);
}

sub _verify_coinbase
{
	my ($self, $script_runner) = @_;
	my $block = $self->block;

	Bitcoin::Crypto::Exception::Transaction->raise(
		'coinbase transaction must have one input'
	) if @{$self->inputs} != 1;

	my $coinbase_data = $self->inputs->[0]->signature_script->to_serialized;

	Bitcoin::Crypto::Exception::Transaction->raise(
		'coinbase data not between 2 and 100 bytes'
	) if length $coinbase_data < 2 || length $coinbase_data > 100;

	if (!defined $block) {
		carp 'trying to verify coinbase transaction but block was not set';
		return;
	}

	Bitcoin::Crypto::Exception::Transaction->raise(
		'coinbase must be the first transaction in a block'
	) unless $block->transactions->[0] == $self;

	# NOTE: most of other coinbase verification (like block reward checking)
	# will be done in a block

	return;
}

signature_for verify => (
	method => !!1,
	named => [
		block => Maybe [InstanceOf ['Bitcoin::Crypto::Block']],
		{default => undef},
		flags => TransactionFlags,
		{default => undef},
	],
	bless => !!0,
);

sub _verify_relative_locktime
{
	my ($self, $input, $block) = @_;
	return unless $self->version >= 2 && !($input->sequence_no & (1 << 31));

	my $sequence = $input->sequence_no;
	my $utxo = $input->utxo;
	my $time_based = $sequence & (1 << 22);
	my $relative_locktime = $sequence & 0x0000ffff;
	my $has_block = defined $block && ($time_based || $block->has_height);
	my $has_utxo_block = $utxo->has_block && ($time_based || $utxo->block->has_height);

	if ($has_block && $has_utxo_block) {
		my $utxo_block = $utxo->block;
		my $now = $time_based ? $block->median_time_past : $block->height;
		my $then = $time_based ? $utxo_block->median_time_past : $utxo_block->height;
		$relative_locktime <<= 9 if $time_based;

		Bitcoin::Crypto::Exception::Transaction->raise(
			'relative locktime was not satisfied'
		) if $now < $then + $relative_locktime;
	}
	else {
		carp 'trying to verify relative locktime but block or utxo block was not set';
	}
}

sub verify
{
	my ($self, $args) = @_;

	if ($args->{block}) {
		carp 'passing block parameter to verify method is deprecated: call set_block on transaction instead';
		$self->set_block($args->{block});
	}

	my $block = $self->block;
	my $inputs = $self->inputs;
	my $outputs = $self->outputs;

	Bitcoin::Crypto::Exception::Transaction->raise(
		'transaction has no inputs'
	) if !@$inputs;

	Bitcoin::Crypto::Exception::Transaction->raise(
		'transaction has no outputs'
	) if !@$outputs;

	my $script_runner = Bitcoin::Crypto::Script::Runner->new(
		transaction => $self,
		flags => $args->{flags},
	);

	# check output values
	Bitcoin::Crypto::Exception::Transaction->raise(
		'output value is out of range'
	) if any { $_->value > MAX_MONEY } @$outputs;

	# use special procedure if coinbase
	return $self->_verify_coinbase($script_runner)
		if $self->is_coinbase;

	Bitcoin::Crypto::Exception::Transaction->raise(
		'transaction has duplicate inputs'
	) if @$inputs != uniqstr map { $_->prevout } @$inputs;

	Bitcoin::Crypto::Exception::Transaction->raise(
		'output value exceeds input'
	) if $self->fee(!!1) < 0;

	# locktime checking
	if (
		$self->locktime > 0 && any {
			$_->sequence_no != MAX_SEQUENCE_NO
		} @$inputs
		)
	{
		my $locktime = $self->locktime;
		my $is_timestamp = $locktime >= LOCKTIME_HEIGHT_THRESHOLD;
		if (defined $block && ($is_timestamp || $block->has_height)) {
			Bitcoin::Crypto::Exception::Transaction->raise(
				'locktime was not satisfied'
			) if $locktime >= ($is_timestamp ? $block->median_time_past : $block->height);
		}
		else {
			carp 'trying to verify locktime but block was not set';
		}
	}

	# per-input verification
	foreach my $input_index (keys @{$inputs}) {
		$self->verify_script($input_index, $script_runner);

		# check sequence (BIP 68)
		$self->_verify_relative_locktime($inputs->[$input_index], $block)
			if $script_runner->flags->locktime_sequence;
	}

	# TODO: check if coinbase transaction within 100 blocks is spent in any input

	# TODO: check outputs
	# - do they have non-zero values (other than OP_RETURN)?
	# - do OP_RETURN scripts keep data limit
	# - do they have valid script

	return;
}

sub verify_standard
{
	my ($self, @args) = @_;

	return $self->verify(
		@args,
		flags => Bitcoin::Crypto::Transaction::Flags->new_full
	);
}

sub sign
{
	my ($self, %args) = @_;

	return Bitcoin::Crypto::Transaction::Signer->new_impl($self, \%args);
}

sub dump
{
	my ($self) = @_;

	my $fee = $self->fee;
	my $fee_rate = defined $fee ? int($self->fee_rate * 100) / 100 : '??';
	$fee //= '??';

	my @result;
	push @result, 'Transaction ' . to_format [hex => $self->get_hash];
	push @result, 'version: ' . $self->version;
	push @result, 'size: ' . $self->virtual_size . 'vB, ' . $self->weight . 'WU';
	push @result, "fee: $fee sat (~$fee_rate sat/vB)";
	push @result, 'replace-by-fee: ' . ($self->has_rbf ? 'yes' : 'no');
	push @result, 'locktime: ' . $self->locktime;
	push @result, '';

	push @result, @{$self->inputs} . ' inputs:';
	foreach my $input (@{$self->inputs}) {
		push @result, $input->dump;
		push @result, '';
	}

	push @result, @{$self->outputs} . ' outputs:';
	foreach my $output (@{$self->outputs}) {
		push @result, $output->dump;
		push @result, '';
	}

	return join "\n", @result;
}

1;

__END__
=head1 NAME

Bitcoin::Crypto::Transaction - Bitcoin transaction instance

=head1 SYNOPSIS

	use Bitcoin::Crypto qw(btc_utxo btc_transaction);

	# extract unspent transaction outputs from the previous transaction
	btc_utxo->extract([hex => $serialized_previous_tx]);

	# create transaction from its serialized form
	my $tx = btc_transaction->from_serialized([hex => $serialized_this_tx]);

	# this will verify the transaction and throw an exception if it is not correct
	$tx->verify;

	# dump the transaction in readable format
	print $tx->dump;

=head1 DESCRIPTION

Transaction support in Bitcoin::Crypto is provided on best-effort basis. The
goal is not to reimplement Bitcoin Core, which would most likely lead to
security issues, but rather to provide means to manipulate a set of well-known
standard transaction types. Widely used C<P2PKH>, C<P2SH>, their SegWit
counterparts, C<P2TR> and C<P2MS> are thoroughly tested and should be safe to
use. Still, keep L<Bitcoin::Crypto::Manual/DISCLAIMER> in mind.

See L<Bitcoin::Crypto::Manual/Transactions> for details and guidelines.

=head1 INTERFACE

=head2 Attributes

=head3 version

Integer containing version of the transaction. By default C<1>.

I<Available in the constructor>.

=head3 inputs

The array reference of transaction inputs (L<Bitcoin::Crypto::Transaction::Input>).

It's better to use L</add_input> instead of pushing directly to this array.

=head3 outputs

The array reference of transaction outputs (L<Bitcoin::Crypto::Transaction::Output>).

It's better to use L</add_output> instead of pushing directly to this array.

=head3 locktime

Integer containing locktime of the transaction. By default C<0>.

I<Available in the constructor>.

=head3 block

An optional instance of L<Bitcoin::Crypto::Block>. This reference is weakened.
Block may be required to do some validations when calling L</verify>.

I<Available in the constructor>.

I<writer:> C<set_block>

I<predicate:> C<has_block>

=head2 Methods

=head3 new

	$tx = $class->new(%args)

This is a standard Moo constructor, which can be used to create the object. It
takes arguments specified in L</Attributes>.

Returns class instance.

=head3 add_input

	$object = $object->add_input($input_object)
	$object = $object->add_input(%args)

Adds a new input to the transaction.

If a single scalar is passed, it must be a constructed object of L<Bitcoin::Crypto::Transaction::Input>.

Otherwise expects a hash of arguments passed to L<Bitcoin::Crypto::Transaction::Input/new>.

Returns itself (for chaining).

=head3 add_output

	$object = $object->add_output($output_object)
	$object = $object->add_output(%args)

Same as L</add_input>, but adds an output (L<Bitcoin::Crypto::Transaction::Output>).

=head3 to_serialized

	$serialized = $object->to_serialized(%params)

Serializes a transaction into a bytestring.

C<%params> can be any of:

=over

=item * C<witness>

Boolean, default C<1>. If C<0> is passed, forces serialization without witness
data. Note that this is a no-op in non-segwit transactions.

=back

=head3 from_serialized

	$object = $class->from_serialized($data, %params)

Deserializes the bytestring C<$data> into a transaction object.

C<%params> can be any of:

=over

=item * C<pos>

Position for partial string decoding. Optional. If passed, must be a scalar
reference to an integer value.

This integer will mark the starting position of C<$bytestring> from which to
start decoding. It will be set to the next byte after end of transaction stream.

=back

Keep in mind it's best to have a full set of UTXOs registered. If they are not,
an exception may be raised if a function requires full UTXO data. That
exception will contain transaction ID and output index, which should help you
fill in the blanks. See L<Bitcoin::Crypto::Transaction::UTXO> for details.

=head3 get_hash

	$hash = $object->get_hash(%params)

Returns the hash of the transaction, also used as its id. The return value is a
bytestring.

C<%params> can be any of:

=over

=item * C<witness>

Whether witness data should be included in the hash. Default: false

=back

NOTE: this method returns the hash in big endian, which is not suitable for
serialized transactions. If you want to manually encode the hash into the
transaction, you should first C<scalar reverse> it.

=head3 txid

	$txid = $object->txid()

Returns the transaction id as a bytestring. Same as calling L</get_hash>
but always with C<< witness => 0 >>.

=head3 wtxid

	$wtxid = $object->wtxid()

Returns the transaction witness id as a bytestring. Same as calling L</get_hash>
but always with C<< witness => 1 >>.

=head3 get_digest

	$digest = $object->get_digest(%params)

This method produces the digest of the transaction. The result is an object of
L<Bitcoin::Crypto::Transaction::Digest::Result> class. Transaction digests can
be signed by L<Bitcoin::Crypto::Key::Private/sign_message>, but for standard
transactions L<Bitcoin::Crypto::Key::Private/sign_transaction> can be used
instead to skip manual work.

It always returns digest as if all verification flags were activated.
Pre-SegWit scripts that look like SegWit (and should produce different digests)
can't contain any signature operations, so flags would not change the behavior
of signature checking.

C<%params> can be any of:

=over

=item * C<signing_index>

This non-negative integer is the index of the input being signed. Required.

=item * C<signing_subscript>

The subscript used in digesting. It is only required for C<P2SH>, C<P2WSH> and
custom scripts.

=item * C<sighash>

The sighash which should be used for the digest. By default
L<Bitcoin::Crypto::Constants/SIGHASH_ALL> for pre-taproot and
L<Bitcoin::Crypto::Constants/SIGHASH_DEFAULT> for taproot.

=item * C<taproot_ext_flag>

Taproot extension flag defined by BIP341 (integer). C<0> (no extension) by
default.

=item * C<taproot_ext>

Taproot extension as a bytestring. No extension by default.

=item * C<taproot_annex>

Taproot annex defined by BIP341 as a bytestring. No annex by default.

Caution: BIP341 warns to not use annex until the meaning of this field is
defined by a softfork.

=back

Note that digest is implemented as a persistent object associated with the
transaction which may hold some data cached for reuse. Adding inputs and
outputs through L</add_input> and L</add_output> will cause this object to be
recreated, since the cache must be invalidated. If you change transaction in a
way that won't clear this cache and you call C<get_digest> repeatedly, you may
force this by calling C<clear_digest_object>.

=head3 get_digest_object

	$digest_object = $object->get_digest_object(%params)

Same as L</get_digest>, but returns an object of
C<Bitcoin::Crypto::Transaction::Digest> class instead of digest result.
Advanced use only.

=head3 fee

	$fee = $object->fee($require_value = !!0)

Returns the fee - the difference between sum of input values and the sum of
output values. The correct fee is always zero or positive integer, but can be
negative for badly built / incomplete transactions, or undefined if the UTXOs
were not registered.

If C<$require_value> is passed as a true value, this function will always
return a defined value, but raise an exception in cases where an undef would be
returned.

=head3 fee_rate

	$fee_rate = $object->fee_rate()

Returns the fee rate - the amount of satoshi per virtual byte (a floating point
value) or undef if C<fee> is undef.

NOTE: since weight of the transaction changes after signing it (due to added
signature / witness data), it is not possible to accurately measure fee rate
prior to signing.

=head3 set_rbf

	$object = $object->set_rbf()

Sets replace-by-fee for the transaction according to BIP125. The modification
of sequence number is always done on the first input. Has no effect if the
transaction already has the RBF rule.

=head3 has_rbf

	$bool = $object->has_rbf()

Returns true if the transaction is subject to replace-by-fee.

=head3 virtual_size

	my $vB_size = $object->virtual_size()

Returns the virtual size of the transaction (in vBytes).

C<virtual_size> is used for fee calculations. Normal transaction data is
calculated as 1 vByte per byte and witness data is calculated as 0.25 vByte per
byte.

=head3 weight

	my $WU_size = $object->weight()

Returns the weight of the transaction (in weight units).

Similar to L</virtual_size>, but normal transaction data is calculated as 4 WU
per byte and witness data is calculated as 1 WU per byte.

=head3 update_utxos

	$object = $object->update_utxos()

This method accepts the transaction as confirmed by the network. It unregisters
all UTXOs it consumed and registers its own outputs as new UTXOs. This means
new transactions can be created without the need to register the new UTXOs
manually.

NOTE: it does not verify the transaction by itself.

=head3 verify

	$object->verify(%params)

Verifies the transaction according to the Bitcoin consensus rules. Returns
nothing, but will throw an exception if the verification failed.

See L<Bitcoin::Crypto::Manual/Known problems with transactions>.

C<%params> can be any of:

=over

=item * C<flags>

An instance of L<Bitcoin::Crypto::Transaction::Flags>. If not passed, full set
of consensus flags will be assumed (same as calling
L<Bitcoin::Crypto::Transaction::Flags/new> with no arguments).

=item * C<block>

Optional instance of L<Bitcoin::Crypto::Block> - used for locktime, sequence
and coinbase verification. If it is not passed and the transaction includes
these checks, it will still verify without an exception but a warning will be
issued.

Including this parameter is deprecated - call C<set_block> before verifying instead.

=back

=head3 verify_standard

	$object->verify_standard(%params)

Same as L</verify>, but assumes a full set of verification C<flags>. This can
be useful to determine whether the transaction is standard and will be relayed,
as opposed to default set of flags which only validates the consensus layer
(whether the transaction can be included in a block).

=head3 is_coinbase

	$bool = $object->is_coinbase()

Returns true if this transaction is coinbase: its first and only input points
to a NULL_UTXO. Does not check any further - actual validation of coinbase is
done in L</verify>.

=head3 sign

	$signer = $object->sign(%args)

This method creates a new instance of L<Bitcoin::Crypto::Transaction::Signer>,
which can be used to build a signature for any transaction regardless of
complexity. It requires user to know what type of output you are signing, and
what the operations of the script are. For signing simple, standard
transactions, L<Bitcoin::Crypto::Key::Private/sign_transaction> should be used
to sign automatically (which uses the signer class under the hood).

To understand what C<%args> can be passed to the method, see
L<Bitcoin::Crypto::Transaction::Signer/Common attributes> and
L<Bitcoin::Crypto::Transaction::Signer/Taproot attributes>. In addition to
those attributes, a C<compat> key can be specified as a true value if a compat
segwit output is being signed (as there is no way to detect it by looking at
the transaction).

=head3 dump

	$text = $object->dump()

Returns a readable description of the transaction.

=head1 SEE ALSO

=over

=item L<Bitcoin::Crypto::Transaction::Input>

=item L<Bitcoin::Crypto::Transaction::Output>

=item L<Bitcoin::Crypto::Transaction::UTXO>

=item L<Bitcoin::Crypto::Script>

=back

=cut

