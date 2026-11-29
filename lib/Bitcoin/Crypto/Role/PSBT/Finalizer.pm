package Bitcoin::Crypto::Role::PSBT::Finalizer;

use v5.14;
use warnings;

use Mooish::Base -standard, -role;
use List::Util qw(first);
use Bitcoin::Crypto qw(btc_script);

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
		return ({type => 'signature', sigs => [$sig->value, $sig->key->to_serialized]})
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
	my @result = ({type => 'signature', sigs => [$script->to_serialized]});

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

		unshift @result, {type => 'signature', sigs => ['', @sigs]};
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
		return ({type => 'witness', sigs => [$sig->value, $sig->key->to_serialized]})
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
			{type => 'witness', sigs => ['', @sigs, $script->to_serialized]},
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

		return (
			{type => 'witness', sigs => [(reverse @sigs), $script->to_serialized, $leaf->key->to_serialized]},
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

		my @signature;
		my @witness;
		foreach my $part (@sig_parts) {
			if ($part->{type} eq 'signature') {
				push @signature, @{$part->{sigs}};
			}
			elsif ($part->{type} eq 'witness') {
				push @witness, @{$part->{sigs}};
			}
			else {
				Bitcoin::Crypto::Exception::PSBT->raise(
					"bad finalizer type: got '$part->{type}', expected 'signature' or 'witness'"
				);
			}
		}

		$self->_finalize($input_index, \@signature, \@witness);

		# TODO remove fields other than unknowns and utxo
		# TODO check sighashes for each signature
	}

	return $self;
}

1;

