package Bitcoin::Crypto::Role::PSBT::Finalizer;

use v5.14;
use warnings;

use Mooish::Base -standard, -role;
use List::Util qw(any all first);
use Bitcoin::Crypto qw(btc_script);
use Bitcoin::Crypto::Constants qw(:psbt);

requires qw(
	version
	get_all_fields
	get_transaction
);

sub _should_finalize_P2PKH
{
	my ($self, $input, $input_index) = @_;

	# are there any partial signatures?
	my @partials = $self->get_all_fields('PSBT_IN_PARTIAL_SIG', $input_index);
	return () unless @partials;

	my $pkh = $input->utxo->output->locking_script->get_raw_address;
	foreach my $sig (@partials) {
		return ({type => 'signature', sigs => [$sig->value], more => [$sig->key->to_serialized]})
			if $sig->key->get_hash eq $pkh;
	}

	return ();
}

sub _should_finalize_P2SH
{
	my ($self, $input, $input_index) = @_;

	# is there a redeem script?
	my $redeem = $self->get_all_fields('PSBT_IN_REDEEM_SCRIPT', $input_index);
	return () unless $redeem;

	my $script = $redeem->value;
	my @result = ({type => 'signature', more => [$script->to_serialized]});

	my $type = $script->type;
	if ($type eq 'P2WPKH' || $type eq 'P2WSH') {
		my $method = "_should_finalize_$type";

		push @result, $self->$method($input, $input_index, $script);
	}
	elsif ($type eq 'P2MS') {

		# are there any partial signatures?
		my @partials = $self->get_all_fields('PSBT_IN_PARTIAL_SIG', $input_index);
		return () unless @partials;

		my $required_sigs = $script->required_sigs;
		my $pubkeys = $script->get_raw_address;
		my @sigs;

		foreach my $pubkey (@{$pubkeys}) {
			foreach my $sig (@partials) {
				next unless $sig->key->to_serialized eq $pubkey;

				push @sigs, $sig->value;
				last;
			}
		}

		return () unless @sigs == $required_sigs;

		unshift @result, (
			{type => 'signature', more => ['']},
			{type => 'signature', sigs => [@sigs]},
		);
	}

	return () unless @result > 1;
	return @result;
}

sub _should_finalize_P2WPKH
{
	my ($self, $input, $input_index, $compat_script) = @_;

	# are there any partial signatures?
	my @partials = $self->get_all_fields('PSBT_IN_PARTIAL_SIG', $input_index);
	return () unless @partials;

	my $to_compare = $compat_script
		? $compat_script->get_raw_address
		: $input->utxo->output->locking_script->get_raw_address
		;

	foreach my $sig (@partials) {
		return ({type => 'witness', sigs => [$sig->value], more => [$sig->key->to_serialized]})
			if $sig->key->get_hash eq $to_compare;
	}

	return ();
}

sub _should_finalize_P2WSH
{
	my ($self, $input, $input_index, $compat_script) = @_;

	my $redeem = $self->get_all_fields('PSBT_IN_WITNESS_SCRIPT', $input_index);
	return () unless $redeem;

	# are there any partial signatures?
	my @partials = $self->get_all_fields('PSBT_IN_PARTIAL_SIG', $input_index);
	return () unless @partials;

	my $script = $redeem->value;
	if ($script->type eq 'P2MS') {
		my $required_sigs = $script->required_sigs;
		my $pubkeys = $script->get_raw_address;
		my @sigs;

		foreach my $pubkey (@{$pubkeys}) {
			foreach my $sig (@partials) {
				next unless $sig->key->to_serialized eq $pubkey;

				push @sigs, $sig->value;
				last;
			}
		}

		return () unless @sigs == $required_sigs;

		return (
			{type => 'witness', more => ['']},
			{type => 'witness', sigs => [@sigs], more => [$script->to_serialized]},
		);
	}

	return ();
}

sub _should_finalize_P2TR_keypath
{
	my ($self, $input, $input_index) = @_;

	my $sig = $self->get_all_fields('PSBT_IN_TAP_KEY_SIG', $input_index);
	return () unless $sig;

	return (
		{type => 'witness', sigs => [$sig->value]},
	);
}

sub _should_finalize_P2TR_scriptpath
{
	my ($self, $input, $input_index) = @_;

	my @leaves = $self->get_all_fields('PSBT_IN_TAP_LEAF_SCRIPT', $input_index);
	return () unless @leaves;

	my @partial_sigs = $self->get_all_fields('PSBT_IN_TAP_SCRIPT_SIG', $input_index);
	return () unless @partial_sigs;

	# first leaf found to be fully signed is served
	foreach my $leaf (@leaves) {
		my $leaf_obj = $leaf->value;
		my $script = $leaf_obj->script;
		next if $script->type ne 'TAPSCRIPT_MULTISIG';

		my $pubkeys = $script->get_raw_address;
		my $required_sigs = $script->required_sigs;

		my @sigs;
		foreach my $pubkey (@{$pubkeys}) {
			my $sig = first {
				my $key = $_->key;
				$key->[0]->get_xonly_key eq $pubkey && $key->[1] eq $leaf_obj->hash;
			} @partial_sigs;

			push @sigs, $sig ? $sig->value : undef;
		}

		foreach my $sig (@sigs) {
			if (defined $sig && $required_sigs > 0) {
				$required_sigs -= 1;
			}
			else {
				$sig = '';
			}
		}

		next if $required_sigs > 0;

		return (
			{
				type => 'witness',
				sigs => [reverse @sigs],
				more => [$script->to_serialized, $leaf->key->to_serialized]
			},
		);
	}

	return ();
}

sub _should_finalize_P2TR
{
	my ($self, $input, $input_index) = @_;

	my @res = $self->_should_finalize_P2TR_keypath($input, $input_index);
	@res = $self->_should_finalize_P2TR_scriptpath($input, $input_index)
		unless @res;

	return @res;
}

sub _should_finalize
{
	my ($self, $input, $input_index) = @_;

	# is this input finalized already?
	my $signature_field = $self->get_all_fields('PSBT_IN_FINAL_SCRIPTSIG', $input_index);
	my $witness_field = $self->get_all_fields('PSBT_IN_FINAL_SCRIPTWITNESS', $input_index);
	return () if $signature_field || $witness_field;

	# custom script - unsupported
	my $type = $input->utxo->output->locking_script->type;
	return () unless defined $type;

	# some types are defined but unsupported (P2PK, nulldata)
	my $method = $self->can("_should_finalize_$type");
	return () unless $method;

	return $self->$method($input, $input_index);
}

sub _finalize
{
	my ($self, $input_index, $signature, $witness) = @_;

	# according to BIP174 - don't set SCRIPTSIG or SCRIPTWITNESS at all if
	# there are no signatures in each one of them

	if (@$signature) {
		my $script = btc_script->new;

		for my $part (@$signature) {
			$script->push($part);
		}

		$self->add_field(
			type => 'PSBT_IN_FINAL_SCRIPTSIG',
			index => $input_index,
			value => $script,
		);
	}

	if (@$witness) {
		$self->add_field(
			type => 'PSBT_IN_FINAL_SCRIPTWITNESS',
			index => $input_index,
			value => $witness,
		);
	}

	# list all fields to remove, since according to BIP174, unknown fields
	# should not be removed. Treat all proprietary fields as unknown.
	# this list is complete for BIPs 174. 370 and 371
	state $to_remove = {
		map { $_ => 1 }
			qw(
			PSBT_IN_PARTIAL_SIG
			PSBT_IN_SIGHASH_TYPE
			PSBT_IN_REDEEM_SCRIPT
			PSBT_IN_WITNESS_SCRIPT
			PSBT_IN_BIP32_DERIVATION
			PSBT_IN_POR_COMMITMENT
			PSBT_IN_RIPEMD160
			PSBT_IN_SHA256
			PSBT_IN_HASH160
			PSBT_IN_HASH256
			PSBT_IN_TAP_KEY_SIG
			PSBT_IN_TAP_SCRIPT_SIG
			PSBT_IN_TAP_LEAF_SCRIPT
			PSBT_IN_TAP_BIP32_DERIVATION
			PSBT_IN_TAP_INTERNAL_KEY
			PSBT_IN_TAP_MERKLE_ROOT
			)
	};

	foreach my $field_info ($self->list_fields) {
		next unless $field_info->[0]->map_type eq PSBT_INPUT_MAP;
		next unless $field_info->[1] == $input_index;
		next unless $to_remove->{$field_info->[0]->name};

		$self->remove_all_fields(@{$field_info});
	}
}

sub finalize
{
	my ($self) = @_;

	my $version = $self->version;
	my $tx = $self->get_transaction;
	my $inputs = $tx->inputs;

	foreach my $input_index (0 .. $#{$inputs}) {
		my @sig_parts = $self->_should_finalize($inputs->[$input_index], $input_index);
		next unless @sig_parts;

		my @to_check;
		my @signature;
		my @witness;
		foreach my $part (@sig_parts) {
			my $to_push = $part->{type} eq 'signature'
				? \@signature
				: $part->{type} eq 'witness' ? \@witness
				: die "bad PSBT finalizer part type $part->{type}"
				;

			push @to_check, @{$part->{sigs}}
				if $part->{sigs};

			push @{$to_push}, @{$part->{sigs}}
				if $part->{sigs};

			push @{$to_push}, @{$part->{more}}
				if $part->{more};
		}

		# check sighashes in signatures
		# NOTE: partial signatures are typed bytestrings of certain length (at
		# PSBT::FieldType level), so empty strings here must come from the
		# finalization process itself, not from PSBT fields. This makes it safe
		# to skip checking if the script is taproot and simply filter out empty
		# signatures
		# NOTE: no checking for SIGHASH_DEFAULT (0x00) - may be a problem, but it
		# is never present in the signature anyway
		my $sighash = $self->get_all_fields('PSBT_IN_SIGHASH_TYPE', $input_index);
		if ($sighash && $sighash->value) {
			my $sighash_byte = chr $sighash->value;
			foreach my $item (@to_check) {
				Bitcoin::Crypto::Exception::PSBT->raise(
					"bad sighash in PSBT input $input_index"
				) if length $item && substr($item, -1) ne $sighash_byte;
			}
		}

		$self->_finalize($input_index, \@signature, \@witness);
	}

	Bitcoin::Crypto::Exception::PSBT->raise(
		'could not finalize the PSBT: unable to finalize all inputs'
	) unless $self->is_final;

	return $self;
}

sub is_final
{
	my ($self) = @_;

	my %final_map;
	foreach my $field_info ($self->list_fields) {
		my $name = $field_info->[0]->name;
		next unless any { $name eq $_ } qw(
			PSBT_IN_FINAL_SCRIPTSIG
			PSBT_IN_FINAL_SCRIPTWITNESS
		);

		$final_map{$field_info->[1]} = 1;
	}

	# PSBT with no inputs to be finalized is not considered final
	return !!0 unless %final_map;

	# PSBT is considered final if all inputs have a final field
	return all { $final_map{$_} } 0 .. $self->input_count - 1;
}

1;

