package Bitcoin::Crypto::Transaction::Signer::Role::KeyHash;

use v5.14;
use warnings;

use Mooish::Base -standard, -role;
use Types::Common qw(signature_for);    # make sure we don't import 'signature'
use Scalar::Util qw(blessed);

use Bitcoin::Crypto::Types -types;

requires qw(
	add_signature
	add_bytes
);

sub _add_pkh
{
	my ($self, $privkey, $args) = @_;

	$self->add_bytes($privkey->get_public_key->to_serialized);
}

before 'add_signature' => sub {
	my ($self, $privkey) = @_;

	Bitcoin::Crypto::Exception::Sign->raise(
		'public key hash type of script can only be signed with a private key'
	) unless blessed $privkey && $privkey->isa('Bitcoin::Crypto::Key::Private');

	$self->_add_pkh($privkey);
};

1;

