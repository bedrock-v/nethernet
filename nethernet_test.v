module nethernet

import crypto.ecdsa
import encoding.base64
import encoding.hex
import time
import bedrock_v.webrtc
import bedrock_v.webrtc.dtls
import bedrock_v.webrtc.sctp

const sample_sdp = 'v=0\r\n' + 'o=- 1 2 IN IP4 127.0.0.1\r\n' + 's=-\r\n' + 't=0 0\r\n' +
	'a=group:BUNDLE 0\r\n' + 'm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n' +
	'c=IN IP4 0.0.0.0\r\n' + 'a=ice-ufrag:AbCd\r\n' + 'a=ice-pwd:0123456789abcdef0123\r\n' +
	'a=fingerprint:sha-256 AA:BB:CC:DD\r\n' + 'a=setup:actpass\r\n' + 'a=mid:0\r\n' +
	'a=sctp-port:5000\r\n' + 'a=max-message-size:262144\r\n'

fn test_signal_round_trip() {
	sig := Signal{
		typ:           signal_type_offer
		connection_id: 1234567890
		data:          'v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\n'
	}
	parsed := Signal.parse(sig.str())!

	assert parsed.typ == sig.typ
	assert parsed.connection_id == sig.connection_id
	assert parsed.data == sig.data
}

fn test_signal_parse_rejects_malformed_input() {
	if _ := Signal.parse('CANDIDATEADD') {
		assert false, 'a signal with no data was accepted'
	}
	if _ := Signal.parse('CANDIDATEADD notanumber candidate:1') {
		assert false, 'a signal with a non-numeric connection ID was accepted'
	}
}

fn test_format_ice_candidate_adds_the_extensions_the_game_expects() {
	line := 'candidate:1 1 udp 2130706431 192.168.1.2 50000 typ host'
	formatted := format_ice_candidate(3, line, 'AbCd')

	assert formatted.contains('generation 0')
	assert formatted.contains('ufrag AbCd')
	assert formatted.contains('network-id 3')
	assert formatted.contains('network-cost 0')
	assert formatted.starts_with('candidate:1 1 udp 2130706431 192.168.1.2 50000 typ host')
}

fn test_format_ice_candidate_keeps_the_related_address() {
	line := 'a=candidate:2 1 udp 1694498815 203.0.113.5 50001 typ srflx raddr 192.168.1.2 rport 50000'
	formatted := format_ice_candidate(0, line, 'ufragvalue')

	assert formatted.contains('raddr 192.168.1.2')
	assert formatted.contains('rport 50000')
	assert formatted.contains('ufrag ufragvalue')
}

fn test_description_attributes_are_read_from_the_right_scope() {
	assert media_attribute(sample_sdp, 'ice-ufrag')? == 'AbCd'
	assert media_attribute(sample_sdp, 'max-message-size')? == '262144'
	// ice-ufrag is a media attribute, so it must not be found at session scope.
	if _ := session_attribute(sample_sdp, 'ice-ufrag') {
		assert false, 'a media attribute was read as a session attribute'
	}
}

fn test_embed_candidates_writes_them_into_the_media_section() {
	embedded := embed_candidates(sample_sdp, [
		'candidate:1 1 udp 2130706431 10.0.0.1 5000 typ host',
	])
	lines := embedded.split_into_lines()

	pwd_index := lines.index('a=ice-pwd:0123456789abcdef0123')
	candidate_index := lines.index('a=candidate:1 1 udp 2130706431 10.0.0.1 5000 typ host')
	assert pwd_index >= 0
	assert candidate_index == pwd_index + 1
	assert description_candidates(embedded).len == 1
}

fn test_identity_assertion_round_trip() {
	private_key := ecdsa.PrivateKey.new(nid: .secp384r1)!
	identity := generate_server_identity(private_key, 'self')!

	signed := inject_identity(sample_sdp, identity.sign(sample_sdp)!)
	data := extract_identity(signed) or {
		assert false, 'the injected identity could not be read back'
		return
	}

	assert data.domain == 'self'
	assert data.protocol == 'default'
	assert data.valid()

	public_key := claim_public_key(data.token, true)!
	data.verify(signed, public_key)!
}

fn test_identity_assertion_does_not_verify_against_another_description() {
	private_key := ecdsa.PrivateKey.new(nid: .secp384r1)!
	identity := generate_server_identity(private_key, 'self')!
	signed := inject_identity(sample_sdp, identity.sign(sample_sdp)!)

	data := extract_identity(signed) or {
		assert false, 'the injected identity could not be read back'
		return
	}
	public_key := claim_public_key(data.token, true)!

	// A different DTLS certificate means different fingerprints, which is what
	// stops an assertion from being replayed onto another connection.
	other := sample_sdp.replace('AA:BB:CC:DD', '11:22:33:44')
	if _ := data.verify(other, public_key) {
		assert false, 'the assertion verified against a description it did not sign'
	}
}

fn test_self_signed_token_must_be_signed_by_the_key_it_claims() {
	private_key := ecdsa.PrivateKey.new(nid: .secp384r1)!
	identity := generate_server_identity(private_key, 'self')!

	mut segments := identity.token.split('.')
	// Corrupt the signature without touching the claims.
	segments[2] = base64url_encode([]u8{len: 96, init: u8(index)})
	if _ := claim_public_key(segments.join('.'), true) {
		assert false, 'a token with a broken signature was accepted'
	}
}

fn test_reissued_token_keeps_the_key_and_is_still_valid() {
	private_key := ecdsa.PrivateKey.new(nid: .secp384r1)!
	identity := generate_server_identity(private_key, 'self')!
	reissued := identity.reissue()!

	assert reissued.domain == identity.domain
	// The key is what a client remembers the server by, so reissuing must not
	// change it - only the token's lifetime moves.
	public_key := claim_public_key(reissued.token, true)!
	assert public_key.equal(claim_public_key(identity.token, true)!)
	assert token_expiry(reissued.token)! > time.now().unix()

	signed := inject_identity(sample_sdp, reissued.sign(sample_sdp)!)
	data := extract_identity(signed) or {
		assert false, 'the reissued identity could not be read back'
		return
	}
	data.verify(signed, public_key)!
}

fn token_expiry(token string) !i64 {
	claims := parse_token_claims(base64url_decode(token.split('.')[1])!)!
	return claims.expires_at
}

fn test_public_key_encoding_round_trip() {
	for nid in [ecdsa.Nid.prime256v1, .secp384r1, .secp521r1] {
		private_key := ecdsa.PrivateKey.new(nid: nid)!
		public_key := private_key.public_key()!

		der := encode_public_key(public_key)!
		decoded := decode_public_key(der)!
		assert decoded.equal(public_key), 'a ${nid} key did not survive the round trip'
	}
}

// openssl_p384_spki is a P-384 key as OpenSSL's i2d_PUBKEY writes it which is
// what a peer on any other stack sends.
const openssl_p384_spki = '3076301006072a8648ce3d020106052b81040022036200047603ab9946d88aea4b191aa5414277b541b1f76ea1c2d287df301322113de9b569c65e55448ea5535e40fecda5c4989013cd40588563f88b91e4b4d3f09f328f83c2e07a62a2a262a66841dd5d36e630bc24961031947c4cc6472a633ee88121'

fn test_a_key_encoded_elsewhere_decodes_to_its_point() {
	der := hex.decode(openssl_p384_spki)!
	key := decode_public_key(der)!
	assert key.uncompressed_bytes()! == der[der.len - 97..]
}

fn test_a_malformed_public_key_is_refused() {
	der := hex.decode(openssl_p384_spki)!

	mut trailing := der.clone()
	trailing << 0x00
	// 0x0a ends the OID of secp256k1, a curve NetherNet doesn't use.
	mut other_curve := der.clone()
	other_curve[19] = 0x0a
	mut unused_bits := der.clone()
	unused_bits[22] = 0x01
	// A P 384 point under the P 256 identifier.
	mut algorithm := oid_ec_public_key.clone()
	algorithm << oid_prime256v1
	mut bits := [u8(0x00)]
	bits << der[der.len - 97..]
	mut body := asn1_tagged(0x30, algorithm)
	body << asn1_tagged(0x03, bits)
	mismatched := asn1_tagged(0x30, body)

	for name, candidate in {
		'trailing bytes':         trailing
		'another curve':          other_curve
		'unused bits':            unused_bits
		'point of another curve': mismatched
	} {
		if _ := decode_public_key(candidate) {
			assert false, 'a key with ${name} decoded'
		}
	}
}

fn test_a_der_length_past_the_input_is_refused() {
	for der in [
		[u8(0x30), 0x84, 0x7f, 0xff, 0xff, 0xff, 0x00],
		[u8(0x30), 0x84, 0x7f, 0xff, 0xff, 0xfa, 0x00],
		[u8(0x30), 0x84, 0xff, 0xff, 0xff, 0xff, 0x00],
		[u8(0x30), 0x82, 0x01, 0x00, 0x00],
	] {
		if _ := decode_public_key(der) {
			assert false, 'a key declaring more bytes than it has decoded'
		}
	}
}

fn test_der_and_raw_signatures_convert_both_ways() {
	private_key := ecdsa.PrivateKey.new(nid: .secp384r1)!
	der := private_key.sign('payload'.bytes())!

	raw := der_signature_to_raw(der, 48)!
	assert raw.len == 96

	public_key := private_key.public_key()!
	assert public_key.verify('payload'.bytes(), raw_signature_to_der(raw)!)!
}

fn test_messages_reassemble_from_segments() {
	mut conn := &Conn{}
	// Three segments of one message: the counter names how many are still to
	// come, so only the last one completes it.
	_, first := conn.accept_segment(.reliable, [u8(2), `a`])!
	assert !first
	_, second := conn.accept_segment(.reliable, [u8(1), `b`])!
	assert !second
	payload, complete := conn.accept_segment(.reliable, [u8(0), `c`])!
	assert complete
	assert payload == 'abc'.bytes()
}

fn test_out_of_sequence_segments_are_rejected() {
	mut conn := &Conn{}
	conn.accept_segment(.reliable, [u8(3), `a`])!
	if _, _ := conn.accept_segment(.reliable, [u8(1), `b`]) {
		assert false, 'a segment that skipped the sequence was accepted'
	}
}

fn test_unreliable_channel_refuses_segmented_messages() {
	mut conn := &Conn{}
	if _, _ := conn.accept_segment(.unreliable, [u8(1), `a`]) {
		assert false, 'a segmented message was accepted on the unreliable channel'
	}
}

fn test_data_channel_parameters_match_the_game() {
	assert MessageReliability.reliable.label() == 'ReliableDataChannel'
	assert MessageReliability.unreliable.label() == 'UnreliableDataChannel'
	assert MessageReliability.reliable.options().ordered
	assert MessageReliability.unreliable.options().max_retransmits? == 0
}

// A peer that writes the attribute into its media section still means it. The
// game's own client does, and a description carries no second `a=identity` to
// confuse it with.
fn test_identity_assertion_is_read_below_the_media_section() {
	private_key := ecdsa.PrivateKey.new(nid: .secp384r1)!
	identity := generate_server_identity(private_key, 'self')!
	signed := inject_identity(sample_sdp, identity.sign(sample_sdp)!)

	mut attribute := ''
	mut without := []string{}
	for line in signed.split_into_lines() {
		if line.starts_with('a=identity:') {
			attribute = line
			continue
		}
		if line != '' {
			without << line
		}
	}
	assert attribute != ''
	below := without.join('\r\n') + '\r\n' + attribute + '\r\n'

	data := extract_identity(below) or {
		assert false, 'an identity below the media section was not read'
		return
	}
	assert data.domain == 'self'
	assert data.valid()
}

// The assertion travels as a JSON object inside a JSON string. An
// implementation that nests it directly is read the same way.
fn test_identity_assertion_accepts_a_nested_assertion() {
	private_key := ecdsa.PrivateKey.new(nid: .secp384r1)!
	identity := generate_server_identity(private_key, 'self')!
	data := identity.sign(sample_sdp)!

	nested :=
		base64.encode('{"assertion":{"fingerprints":${json_string(data.fingerprints)},"token":${json_string(data.token)}},"idp":{"domain":"self","protocol":"default"}}'.bytes())
	read := extract_identity('${sample_sdp}a=identity:${nested}\r\n') or {
		assert false, 'a nested assertion was not read'
		return
	}
	assert read.token == data.token
	assert read.fingerprints == data.fingerprints
	assert read.valid()
}

// 26.50 client names no identity provider domain.
fn test_identity_assertion_with_an_empty_domain_is_read() {
	private_key := ecdsa.PrivateKey.new(nid: .secp384r1)!
	identity := generate_server_identity(private_key, 'self')!
	data := identity.sign(sample_sdp)!

	inner := '{"fingerprints":${json_string(data.fingerprints)},"token":${json_string(data.token)}}'
	encoded := base64.encode('{"assertion":${json_string(inner)},"idp":{"domain":"","protocol":"default"}}'.bytes())
	read := extract_identity('${sample_sdp}a=identity:${encoded}\r\n') or {
		assert false, 'an assertion with an empty domain was not read: ${err}'
		return
	}
	assert read.token == data.token
	assert read.domain == ''
}

fn test_an_unreadable_id_assertion_is_not_mistaken_for_none() {
	if _ := extract_identity(sample_sdp) {
		assert false, 'a description without an assertion yielded one'
	} else {
		assert err is NoIdentity
	}
	broken := base64.encode('{"assertion":"{}","idp":{"protocol":"default"}}'.bytes())
	if _ := extract_identity('${sample_sdp}a=identity:${broken}\r\n') {
		assert false, 'a malformed assertion was read'
	} else {
		assert err !is NoIdentity
	}
}

// SilentSignaling is a signalling channel nobody ever offers anything on.
struct SilentSignaling {}

fn (s &SilentSignaling) network_id() string {
	return '1'
}

fn (s &SilentSignaling) disable_trickle_ice() bool {
	return false
}

fn (mut s SilentSignaling) signal(sig Signal) ! {}

fn (mut s SilentSignaling) notify(n Notifier) int {
	return 0
}

fn (mut s SilentSignaling) stop_notify(id int) {}

fn (mut s SilentSignaling) credentials() !Credentials {
	return Credentials{}
}

fn (mut s SilentSignaling) pong_data(data []u8) {}

fn (mut s SilentSignaling) is_closed() bool {
	return false
}

fn test_accept_fails_when_the_listener_closes_during_the_wait() {
	mut signaling := &SilentSignaling{}
	mut l := listen(mut signaling, ListenConfig{})!
	waiting := spawn fn [mut l] () bool {
		l.accept(10 * time.second) or { return true }
		return false
	}()
	time.sleep(100 * time.millisecond)
	l.close()
	assert waiting.wait(), 'accept returned a connection from a closed listener'
}

fn watched_conn() !&Conn {
	mut pc := webrtc.PeerConnection.new()!
	mut c := &Conn{
		pc: pc
	}
	c.reliable = pc.create_data_channel(MessageReliability.reliable.label(), MessageReliability.reliable.options())!
	c.start_watch()
	return c
}

fn watcher_running(mut c Conn) bool {
	c.close_mu.lock()
	defer {
		c.close_mu.unlock()
	}
	return c.watching
}

fn wait_watcher_gone(mut c Conn) bool {
	for _ in 0 .. 50 {
		if !watcher_running(mut c) {
			return true
		}
		time.sleep(20 * time.millisecond)
	}
	return false
}

fn receive_until_error(mut c Conn) string {
	c.receive(.reliable, 10 * time.second) or { return err.msg() }
	return 'received'
}

fn test_a_dead_peer_connection_closes_the_conn_and_wakes_a_pending_receive() {
	mut c := watched_conn()!
	start := time.now()
	reader := spawn receive_until_error(mut c)
	time.sleep(50 * time.millisecond)
	c.pc.close()
	msg := reader.wait()
	assert msg.contains('closed')
	assert wait_watcher_gone(mut c)
	assert time.since(start) < 2 * time.second
	assert c.close_note == 'the peer connection closed'
}

fn test_closing_locally_stops_the_watcher() {
	mut c := watched_conn()!
	assert watcher_running(mut c)
	c.close()
	assert wait_watcher_gone(mut c)
	assert c.close_note == ''
}

fn test_close_and_start_watch_are_safe_to_repeat_concurrently() {
	mut c := watched_conn()!
	c.start_watch()
	mut closers := []thread{}
	for _ in 0 .. 8 {
		closers << spawn fn (mut c Conn) {
			c.close()
		}(mut c)
	}
	closers.wait()
	c.close()
	c.start_watch()
	assert wait_watcher_gone(mut c)
	assert c.is_closed()
}
