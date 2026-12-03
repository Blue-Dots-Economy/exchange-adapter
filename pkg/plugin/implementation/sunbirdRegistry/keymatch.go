package sunbirdRegistry

// matches reports whether the key id from a signature header names this key.
// The signer sends its own key id (the keyset's uniqueKeyID), which the
// registry record carries as keyId. A keyset's signing and encryption keys
// share that id, so a keyId match counts only for a signing key. The
// registry-assigned osid is still accepted as before.
func (k key) matches(keyID string) bool {
	if keyID == "" {
		return false
	}
	return k.OSID == keyID || (k.KeyID == keyID && k.isSigning())
}
