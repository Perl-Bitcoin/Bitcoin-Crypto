package Bitcoin::Crypto::Transaction::Signer::P2TR;

use v5.14;
use warnings;

use Mooish::Base -standard;

use Bitcoin::Crypto::Exception;
use Bitcoin::Crypto::Constants qw(:sighash);
use Bitcoin::Crypto::Types -types;
use Bitcoin::Crypto::Script::Runner;
use Bitcoin::Crypto::Util::Internal qw(get_taproot_ext);

extends 'Bitcoin::Crypto::Transaction::Signer::Taproot';

has option 'script_tree' => (
	coerce => BitcoinScriptTree,
);

has option 'leaf_id' => (
	coerce => ByteStr,
);

has option 'public_key' => (
	isa => InstanceOf ['Bitcoin::Crypto::Key::Public'],
);

has param 'taproot_ext_flag' => (
	isa => PositiveOrZeroInt,
	default => 1,
);

has field 'script_spend' => (
	lazy => 1,
);

has extended 'script' => (
	lazy => 1,
	init_arg => undef,
);

sub _build_script
{
	my ($self) = @_;

	if ($self->script_spend) {
		return $self->script_tree->get_leaf($self->leaf_id)->script;
	}
	else {
		my $segwit_program = $self->transaction->inputs->[$self->signing_index]->utxo->output->locking_script;
		my $runner = $segwit_program->run;
		my $pubkey = $runner->stack->[-1];

		return Bitcoin::Crypto::Script::Common->new(TR => $pubkey);
	}
}

sub _build_script_spend
{
	my ($self) = @_;

	return $self->has_leaf_id && $self->has_script_tree && $self->has_public_key;
}

sub _build_runner
{
	my ($self) = @_;

	my $runner = $self->SUPER::_build_runner;

	if ($self->script_spend) {
		$runner->transaction->set_taproot_ext_flag(1);
		$runner->transaction->set_script_tree($self->script_tree);
		$runner->transaction->set_leaf_id($self->leaf_id);
	}

	return $runner;
}

sub _get_taproot_ext
{
	my ($self, $codesep_pos) = @_;

	return undef unless $self->script_spend;

	my $ext = get_taproot_ext(
		$self->taproot_ext_flag, {
			script_tree => $self->script_tree,
			leaf_id => $self->leaf_id,
			codesep_pos => $codesep_pos,
		}
	);

	return $ext;
}

sub _find_next_sigop
{
	my ($self, $error) = @_;

	my $runner = $self->SUPER::_find_next_sigop($error);

	# set some budget to avoid failure
	$runner->transaction->set_sigop_budget(0);
	return $runner;
}

sub _initialize
{
	my ($self) = @_;

	if ($self->script_spend) {
		my $control_block = $self->script_tree->get_control_block($self->leaf_id, $self->public_key);
		push @{$self->signature}, $control_block->to_serialized, $self->script->to_serialized;
	}
}

sub _get_signature
{
	my ($self, $privkey, $args) = @_;
	my $runner = $self->_runner;

	# make sure we have a taproot output key
	# NOTE: if this is a script spend, tweaking the key with script tree is
	# erroneus - the tree merkle root itself will be affected by the public
	# key, so it's not possible to do it that way.
	$privkey = $privkey->get_taproot_output_key(
		!$self->script_spend && $self->has_script_tree ? $self->script_tree->get_merkle_root : undef
	);
	my $pubkey = $privkey->get_public_key;

	# taproot opcodes simplify things - no need to handle multisig
	my $script_pubkey = $runner->stack->[-1];
	Bitcoin::Crypto::Exception::Sign->raise(
		'bad private key for public key encountered in script sigop at position ' . $runner->pos
	) unless $script_pubkey eq $pubkey->get_xonly_key;

	my $digest_obj = $runner->transaction->get_digest_object(
		sighash => $args->{sighash},
		taproot_ext => $self->_get_taproot_ext($runner->codeseparator),
	);

	my $signature = $privkey->sign_message($digest_obj->get_digest);
	if ($digest_obj->sighash != SIGHASH_DEFAULT) {
		$signature .= pack 'C', $digest_obj->sighash;
	}

	return $signature;
}

1;

