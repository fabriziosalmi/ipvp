#!/usr/bin/env python3
"""Break-tests: disable one fix at a time and require its regression test to fail.

Each case rewrites one or more exact snippets of the source, runs the test (or the
fuzz target) that guards the fix, and restores the file. A case passes only when the
guarding test passed on the intact tree and fails on the mutated one.

  python3 scripts/breaktest.py            # every case
  python3 scripts/breaktest.py R1 S1      # only these
  python3 scripts/breaktest.py --list

Run it from the repository root on a clean work tree: it refuses to start otherwise,
and checks at the end that every file is back as it was.
"""

import pathlib
import subprocess
import sys

FUZZ_TIME = "30s"

# (id, what is disabled, [(file, old, new), ...], test regex or "fuzz:<Target>")
CASES = [
    # v0.7.0 fixes
    ("V1", "node withholds a record under a revoked zone",
     [("cache.go", "\tif revoked, zrs := c.revokingEnvelopesLocked(e.Record); revoked {",
       "\tif revoked, zrs := c.revokingEnvelopesLocked(e.Record); revoked && false {")],
     "TestZoneRevocationEnforcedOnFindRecordPath"),
    ("V2", "resolver honours zone revocations",
     [("resolver.go", "\t\trs.considerZoneRevocation(raw)\n", "\n")],
     "TestResolverRejectsRecordWhenAnyPeerHoldsZoneRevocation"),
    ("V3", "zone revocations persist across a restart",
     [("state.go", "\t\t\t_, _, _ = n.Cache.PutZoneRevocation(f.Val)\n", "\n")],
     "TestZoneRevocationPersistsAcrossRestart"),
    ("V4", "zone revocation table cap",
     [("cache.go", "\tif !exists && len(c.zoneRevokes) >= maxZoneRevocations && !c.makeRoomForRevocationLocked(now) {",
       "\tif false {")],
     "TestZoneRevocationTableIsBounded"),
    ("V5", "multicast ANNOUNCE is handled",
     [("node.go", "\t\tcase MsgAnnounce, MsgStore:\n\t\t\t// revoke", "\t\tcase 0xEE:\n\t\t\t// revoke")],
     "TestMulticastAnnounceIsStored"),
    ("V6", "PONG keeps the IPv6 zone",
     [("node_handlers.go", "Port: pp, Zone: raddr.Zone}", "Port: pp}")],
     "TestPongPreservesIPv6Zone"),
    # the IPv6 multicast interface
    ("M1", "IPv6 multicast never joins on a point-to-point interface (utun)",
     [("mcast6.go", " ||\n\t\tc.Flags&net.FlagLoopback != 0 || c.Flags&net.FlagPointToPoint != 0 {",
       " ||\n\t\tc.Flags&net.FlagLoopback != 0 {")],
     "TestMulticast6JoinsOnTheDefaultRouteInterfaceNeverOnATunnel"),
    ("M2", "IPv6 multicast prefers the interface of the default route",
     [("mcast6.go", "\tfor _, ra := range routeAddrs {", "\tfor _, ra := range routeAddrs[:0] {")],
     "TestMulticast6JoinsOnTheDefaultRouteInterfaceNeverOnATunnel"),
    ("M3", "an interface without an IPv6 link-local address is passed over",
     [("mcast6.go", "\t\tif a.Is6() && a.IsLinkLocalUnicast() {", "\t\tif a.IsValid() {")],
     "TestMulticast6JoinsOnTheDefaultRouteInterfaceNeverOnATunnel"),
    ("M4", "an IPv6 multicast address with a zone joins on that interface",
     [("node.go", "\tif gaddr.Zone != \"\" {\n\t\t// An address with a zone", "\tif false {\n\t\t// An address with a zone")],
     "TestMulticast6JoinsOnTheInterfaceTheAddressNames"),
    ("V7", "a STORE sender is probed, not admitted",
     [("node_handlers.go", "\t_ = n.SendPing(raddr)\n}", "\tn.AddPeer(raddr)\n}")],
     "TestStoreDoesNotAdmitUnverifiedSender"),
    ("V8", "sequence high-water mark survives pruning",
     [("cache.go", "\t\t\tdrop = force || now.Sub(expiredAt) > expiredRetention",
       "\t\t\tdrop = true || expiredAt.IsZero()")],
     "TestPruneKeepsSequenceHighWaterMark"),
    ("V9", "relay membership needs a cookie",
     [("relay.go", "\t\tif r.validCookie(gid, raddr, got, now) {",
       "\t\tif r.validCookie(gid, raddr, got, now) || true {")],
     "TestBlindRelayForwarding"),
    ("V10", "relay group size cap",
     [("relay.go", "(ok && len(g) >= maxRelayGroupSize) {\n\t\tr.pruneLocked",
       "(ok && false) {\n\t\tr.pruneLocked")],
     "TestBlindRelayCapsGroupSize"),
    ("V11", "relay forwards only from members",
     [("relay.go", "\tif !member || now.Sub(self.lastSeen) > relayClientTTL {\n\t\treturn nil, false\n\t}",
       "\tif !member {\n\t\tself = relayPeer{addr: sender}\n\t}")],
     "TestBlindRelayForwarding"),
    ("V12", "name labels are validated",
     [("records.go", "\tif !isValidName(r.FullName) {\n\t\treturn ServiceRecord{}",
       "\tif r.FullName == \"\" {\n\t\treturn ServiceRecord{}")],
     "TestServiceRecordNameLabelsValidated"),
    ("V13", "an unspecified host is dialled on loopback",
     [("node.go", "\t\treturn net.JoinHostPort(\"127.0.0.1\", port)", "\t\treturn net.JoinHostPort(host, port)")],
     "TestLocalDialAddrReplacesUnspecifiedHost"),
    ("V14", "gossip crosses the relay",
     [("relay_client.go", "\tif n.RelayJoined() {\n\t\t_ = n.SendFrame(n.relay.addr, f)",
       "\tif false {\n\t\t_ = n.SendFrame(n.relay.addr, f)")],
     "TestRelayConnectsIsolatedNodes"),
    ("V15", "a late relay joiner gets the cache",
     [("node_handlers.go", "\t\tn.pushCacheViaRelay(time.Now(), false)\n", "\n")],
     "TestRelayConnectsIsolatedNodes"),
    ("V16", "tunnel deadline is idle-based",
     [("proxy.go", "\t\t_ = srcConn.SetReadDeadline(time.Now().Add(idle))\n\t\tnr, err", "\t\tnr, err")],
     "TestProxyTunnelIdleTimeoutNotLifetimeCap"),
    ("V17", "tunnel deadline is not a lifetime cap",
     [("proxy.go", "\tfor {\n\t\t_ = srcConn.SetReadDeadline(time.Now().Add(idle))",
       "\t_ = srcConn.SetReadDeadline(time.Now().Add(idle))\n\tfor {")],
     "TestProxyTunnelIdleTimeoutNotLifetimeCap"),
    ("V18", "the relay needs a net key",
     [("relay_client.go", "\tif n.NetCipher == nil {\n\t\treturn errors.New",
       "\tif n.NetCipher == nil && false {\n\t\treturn errors.New")],
     "TestEnableRelayRequiresNetKey"),
    # public-surface review
    ("P1", "doctor checks the net_key from the config",
     [("dx.go", "fs.String(\"net-key\", cfg.NetKey, \"net_key file to validate\")",
       "fs.String(\"net-key\", \"\", \"net_key file to validate\")")],
     "TestDoctorReadsConfigWrittenByInit"),
    ("P2", "doctor checks the state file from the config",
     [("dx.go", "fs.String(\"state\", cfg.State, \"state file to validate\")",
       "fs.String(\"state\", \"\", \"state file to validate\")")],
     "TestDoctorReadsConfigWrittenByInit"),
    ("P3", "serve-demo --mcast binds every interface by default",
     [("config.go", "\tif mcast && !explicit {", "\tif false {")],
     "TestServeDemoCtrlAddrWithMulticast"),
    ("P4", "an explicit serve-demo --ctrl wins over --mcast",
     [("config.go", "\tif mcast && !explicit {", "\tif mcast {")],
     "TestServeDemoCtrlAddrWithMulticast"),
    # threat-model review
    ("T1", "a multicast PING gets a probe, not admission",
     [("node.go", "\t\t\t\tn.probePeer(peerAddr)", "\t\t\t\tn.AddPeer(peerAddr)")],
     "TestMulticastPingIsAnsweredByOneProbeOnly"),
    ("T2", "a verified PONG carries the cache to the new peer",
     [("node_handlers.go", "\t\t\t\tn.pushCacheTo(peer)\n", "\n")],
     "TestMulticastDiscoveryIsMutualAfterPong"),
    ("T3", "referrals are literal addresses, never DNS names",
     [("resolver.go", "\tap, err := netip.ParseAddrPort(string(b))",
       ("\tif ua, rerr := net.ResolveUDPAddr(\"udp\", string(b)); rerr == nil {\n\t\treturn ua, true\n\t}\n"
        "\tap, err := netip.ParseAddrPort(string(b))"))],
     "TestReferralsAreLiteralAndBounded"),
    ("T4", "at most 8 referrals per answer",
     [("resolver.go", "\t\t\tif referrals >= maxReferralsPerResp {", "\t\t\tif false {")],
     "TestReferralsAreLiteralAndBounded"),
    ("T5", "at most 64 addresses per resolution",
     [("resolver.go", " || len(rs.visited)+len(rs.queue) >= maxResolvePeers {", " {")],
     "TestReferralsAreLiteralAndBounded"),
    ("T6", "a PING shorter than its PONG is dropped",
     [("node_handlers.go", "\tif len(f.Payload) < 10 {\n\t\treturn\n\t}\n\t// Reply with PONG",
       "\t// Reply with PONG"),
      ("node_handlers.go", "MakePongFrame(n.CtrlPort(), f.Payload[:8])", "MakePongFrame(n.CtrlPort(), f.Payload)")],
     "TestStrictTokenRepliesAreNoLargerThanRequests"),
    ("T7", "FIND_NODE needs a token under --strict-token",
     [("node_handlers.go",
       "\tif n.RequireToken && !n.checkChallengeToken(f.Payload, raddr, time.Now()) {\n\t\treturn\n\t}\n\tvar target",
       "\tvar target")],
     "TestStrictTokenRepliesAreNoLargerThanRequests"),
    ("T8", "the fuzzer alone finds the short PING",
     [("node_handlers.go", "\tif len(f.Payload) < 10 {\n\t\treturn\n\t}\n\t// Reply with PONG",
       "\t// Reply with PONG"),
      ("node_handlers.go", "MakePongFrame(n.CtrlPort(), f.Payload[:8])", "MakePongFrame(n.CtrlPort(), f.Payload)")],
     "fuzz:FuzzNodeDatagram"),
    # replay cache and token default
    ("R1", "the replay check",
     [("node.go", "switch n.replay.check(raw[:NetNonceSize], now) {", "switch replayFresh {")],
     "TestNodeAnswersASealedDatagramOnce"),
    ("R2", "replay generations rotate every 120s, not 60s",
     [("replay.go", "replayRotation = 2 * NetMaxSkewSec * time.Second",
       "replayRotation = NetMaxSkewSec * time.Second")],
     "TestReplayCacheKeepsEveryNonceAsLongAsItCanOpen"),
    ("R3", "a full replay cache refuses",
     [("replay.go", "\tif len(c.cur)+len(c.prev) >= maxReplayNonces {\n\t\treturn replayFull\n\t}\n", "")],
     "TestReplayCacheFailsClosedWhenFull"),
    ("R4", "replays are kept out of net_dropped",
     [("node.go", "\t\tn.stats.replaysDropped.Add(1)\n",
       "\t\tn.stats.replaysDropped.Add(1)\n\t\tn.stats.netDropped.Add(1)\n")],
     "TestNodeAnswersASealedDatagramOnce"),
    ("R5", "--strict-token is on by default",
     [("node.go", "defaultStrictToken = true", "defaultStrictToken = false")],
     "TestStrictTokenIsOnByDefault"),
    ("R6", "doctor warns when strict_token is off",
     [("dx.go", "\tif cfg.StrictToken {\n\t\tfmt.Printf(\"%s strict_token:  on",
       "\tif true {\n\t\tfmt.Printf(\"%s strict_token:  on")],
     "TestDoctorWarnsWhenStrictTokenIsOff"),
    ("R7", "rotation keeps the live generation",
     [("replay.go", "if age >= 2*replayRotation {", "if age >= replayRotation {")],
     "TestReplayCacheKeepsEveryNonceAsLongAsItCanOpen"),
    # ipvp expose
    ("E1", "expose checks the proof",
     [("expose.go", "\tif subtle.ConstantTimeCompare(got[:], want[:]) != 1 {",
       "\tif subtle.ConstantTimeCompare(got[:], want[:]) != 1 && false {")],
     "TestExposeRefusesClientsWithoutTheNetKey"),
    ("E2", "the proof is keyed with the net_key",
     [("expose.go", "\tsub := hmac.New(sha256.New, nc.key[:])", "\tsub := hmac.New(sha256.New, nil)")],
     "TestExposeRefusesClientsWithoutTheNetKey"),
    ("E3", "the proof is bound to the TLS session",
     [("expose.go", "\tmac.Write(ekm)\n", "\t_ = ekm\n")],
     "TestExposeRefusesClientsWithoutTheNetKey"),
    ("E4", "a refused client is closed, never piped",
     [("expose.go", "\t\t}\n\t\treturn\n\t}\n\t_ = tc.SetDeadline(time.Time{})",
       "\t\t}\n\t}\n\t_ = tc.SetDeadline(time.Time{})")],
     "TestExposeRefusesClientsWithoutTheNetKey"),
    ("E5", "the server requires the expose ALPN",
     [("expose.go", "\tif cs.NegotiatedProtocol != ExposeALPN {\n\t\treturn errExposeALPN",
       "\tif false {\n\t\treturn errExposeALPN")],
     "TestExposeWithoutNetKeyIsOpenOnlyWhenAsked"),
    ("E6", "an open expose needs --public",
     [("expose.go", "\tif nc == nil && !public {", "\tif false {")],
     "TestExposeWithoutNetKeyIsOpenOnlyWhenAsked"),
    ("E7", "the upstream is loopback only",
     [("expose.go", "ap.Port() == 0 || !ap.Addr().Unmap().IsLoopback()", "ap.Port() == 0")],
     "TestExposeUpstreamMustBeLoopback"),
    ("E8", "connections beyond the cap are closed",
     [("expose.go", "\t\tdefault:\n\t\t\tst.busy.Add(1)\n\t\t\t_ = raw.Close()\n\t\t\tcontinue\n", "")],
     "TestExposeCapsConcurrentConnections"),
    ("E9", "a closed connection frees its slot",
     [("expose.go", "\t\t\tdefer func() { <-slots }()\n", "")],
     "TestExposeCapsConcurrentConnections"),
    ("E10", "clients offer the expose ALPN",
     [("tls_pin.go", "NextProtos:         []string{ExposeALPN, \"http/1.1\"},",
       "NextProtos:         []string{\"http/1.1\"},")],
     "TestExposeServesALocalServiceThroughTheProxy"),
    ("E11", "the proxy sends the proof",
     [("proxy.go", "\t\tif err := GreetExposed(conn, nc, timeout); err != nil {",
       "\t\t_ = nc\n\t\tif err := error(nil); err != nil {")],
     "TestExposeServesALocalServiceThroughTheProxy"),
    ("E12", "no proof is sent to other pinned services",
     [("expose.go", "\tif cs.NegotiatedProtocol != ExposeALPN {\n\t\treturn nil\n\t}\n", "")],
     "TestPinnedProxyEndToEndAndBreak"),
    ("E13", "a failed dial names every endpoint",
     [("tls_pin.go", "fmt.Sprintf(\"%s: %v\", r.ep.AddrPort(), r.err)", "fmt.Sprintf(\"%v\", r.err)")],
     "TestDialFailureNamesEveryEndpoint"),
    ("E15", "expose refuses a TTL that would revoke its own name",
     [("expose.go", "\tif ttl < minExposeTTL || ttl > MaxTTLSeconds {", "\tif ttl > MaxTTLSeconds {")],
     "TestExposeTTLBounds"),
    ("E16", "a client that predates expose gets a 426 upgrade reply",
     [("expose.go", "\t\t\t_, _ = io.WriteString(tc, exposeUpgradeReply)\n", "")],
     "TestExposeRefusesClientsWithoutTheNetKey"),
    ("E17", "expose publishes the default-route address, not every interface",
     [("expose.go", "\t\t\tif addrs = primaryAddrs(); len(addrs) == 0 {",
       "\t\t\tif addrs = LocalInterfaceAddrs(); len(addrs) == 0 {")],
     "TestExposeDefaultPublishesOneAddressPerFamily"),
    ("E14", "main dispatches expose",
     [("main.go", "\"expose\": cmdExpose, ", "")],
     "TestEveryHelpedCommandIsDispatched"),
    # pinned dial
    ("D1", "a superseded TCP attempt still reports its result",
     [("tls_pin.go", "\t\t\t\t\tresCh <- dialResult{err: errDialSuperseded, ep: target}\n", "")],
     "TestPinnedDialLeavesNoGoroutineBehind"),
    ("D2", "a QUIC attempt reports its result when the context ends",
     [("quic_pin.go", "\t\t\t\t\tresCh <- result{err: dialCtx.Err(), ep: target}\n", "")],
     "TestQUICDialReturnsWhenTheContextEnds"),
    # ipvp status
    ("S1", "ipvp status prints the replay counters",
     [("config.go", ("\tfmt.Printf(\"  %s replays_dropped=%d replay_cache_full=%d\\n\",\n"
                     "\t\tcBold(\"replay:    \"), s.ReplaysDropped, s.ReplayCacheFull)\n"), "")],
     "TestStatusShowsReplayCounters"),
    # ipvp id
    ("I1", "ipvp id prints the public key, never the private one",
     [("cmd_id.go", "\t\tPublicKey: hex.EncodeToString(pub),\n", "\t\tPublicKey: hex.EncodeToString(raw),\n")],
     "TestIDJSONTellsTheIdentityAndNoSecret"),
    ("I2", "ipvp id names a missing identity",
     [("cmd_id.go", "\t\tif os.IsNotExist(err) {\n", "\t\tif false {\n")],
     "TestIDReportRefusesAMissingOrBrokenIdentity"),
    # GET /services and ipvp ls. A revocation is a TTL 0 record, which IsExpired already
    # refuses, so dropping the e.Revoked check alone changes nothing and has no case here.
    ("L1", "the service list leaves out expired records",
     [("cache.go", "!e.Revoked && !e.Record.IsExpired(now) && ", "!e.Revoked && ")],
     "TestServicesListOnlyActiveRecordsByDevice"),
    ("L2", "the service list leaves out records cut by a zone revocation",
     [("cache.go", " && !c.isDelegationRevokedLocked(e.Record)\n}", "\n}")],
     "TestServicesListOnlyActiveRecordsByDevice"),
    ("L3", "the service list goes to loopback clients only",
     [("services.go", "\tif !isLoopbackRemote(r.RemoteAddr) || !isLoopbackHost(r.Host) {\n",
       "\tif !isLoopbackHost(r.Host) {\n")],
     "TestServicesAreServedToThisMachineOnly"),
    ("L4", "the service list refuses a foreign Host header (DNS rebinding)",
     [("services.go", "\tif !isLoopbackRemote(r.RemoteAddr) || !isLoopbackHost(r.Host) {\n",
       "\tif !isLoopbackRemote(r.RemoteAddr) {\n")],
     "TestServicesAreServedToThisMachineOnly"),
    ("L5", "the service list names each record's root zone",
     [("services.go", "\t\t\tRootZone:  ZoneID(r.RootPubKey),\n", "\t\t\tRootZone:  ZoneID(r.ZonePubKey),\n")],
     "TestServicesListOnlyActiveRecordsByDevice"),
    # peer liveness
    ("K1", "the sweep drops a peer that stopped answering",
     [("kbuckets.go", "\t\t\tif !pi.pinned && now.Sub(last) > peerDeadAfter {", "\t\t\tif false {")],
     "TestStalePeersM1ADeadPeerIsDroppedAndNotSaved"),
    ("K2", "a dropped peer is no longer referred",
     [("kbuckets.go", "\t\t\tif !pi.pinned && now.Sub(last) > peerDeadAfter {", "\t\t\tif false {")],
     "TestStalePeersM2ADroppedPeerIsNotReferred"),
    ("K3", "a full bucket makes room for a live peer",
     [("kbuckets.go", "\t\tif seen {\n\t\t\tvictim = rt.stalestLocked(b, now)", "\t\tif false {\n\t\t\tvictim = rt.stalestLocked(b, now)")],
     "TestStalePeersM3AFullBucketMakesRoomOnlyForALivePeer"),
    ("K4", "a full bucket never gives up a peer seen lately",
     [("kbuckets.go", "if pi.pinned || (!pi.seen.IsZero() && now.Sub(pi.seen) <= peerReplaceAfter) {", "if pi.pinned {")],
     "TestStalePeersM3AFullBucketMakesRoomOnlyForALivePeer"),
    ("K5", "live peers come first when a record is stored",
     [("kbuckets.go", "\t\tif li != lj {\n", "\t\tif false && li != lj {\n")],
     "TestStalePeersM5ANewDeviceGetsPublishedRecordsPastDeadAddresses"),
    ("K6", "a configured seed is never dropped",
     [("node.go", "\t\tn.rt.Pin(addr)\n", "")],
     "TestPeerLivenessN1ASeedStaysButIsNotSavedOrCounted"),
    ("K7", "only peers seen lately are saved",
     [("kbuckets.go", "\t\t\tif !pi.pinned && !pi.seen.IsZero() && now.Sub(pi.seen) <= peerDeadAfter {\n\t\t\t\tout = append(out, a)",
       "\t\t\tif pi != nil {\n\t\t\t\tout = append(out, a)")],
     "TestPeerLivenessN1ASeedStaysButIsNotSavedOrCounted"),
    ("K8", "a peer read from the state file is not live until it answers",
     [("state.go", "\t\t\t\tif n.addPeerTracked(addr) {", "\t\t\t\tif n.markSeen(addr, now) {")],
     "TestPeerLivenessN3ALoadedPeerCountsOnlyAfterItAnswers"),
    ("K9", "the peer count is the live peers",
     [("metrics.go", "\t\tPeers:             n.LivePeers(now),", "\t\tPeers:             len(n.Peers()),")],
     "TestPeerLivenessN4TheCountIsLivePeers"),
    ("K10", "the sweep PINGs the quiet peers",
     [("kbuckets.go", "\t\t\tif pi.seen.IsZero() || now.Sub(pi.seen) > peerRefreshAfter {\n\t\t\t\tping = append(ping, a)",
       "\t\t\tif false {\n\t\t\t\tping = append(ping, a)")],
     "TestPeerLivenessN5TheSweepPingsOnlyQuietPeers"),
    ("K11", "a known peer that went quiet is probed again when it speaks",
     [("node_handlers.go", "|| !n.rt.Quiet(raddr, time.Now()) {", "|| n.rt.Contains(raddr) {")],
     "TestPeerLivenessN6AQuietKnownPeerIsProbedWhenItSpeaks"),
    ("K12", "Serve PINGs the loaded peers at once",
     [("node_handlers.go", "\tn.sweepPeers(time.Now())\n\tgo func() {", "\tgo func() {")],
     "TestPeerLivenessN7ServePingsLoadedPeersAtStart"),
    # an expose follows the host to another network, and wakes up
    ("W1", "an expose publishes its new address at once",
     [("expose.go", "\t\t\t\tif eps := current(); len(eps) > 0 && !sameEndpoints(eps, rec.Endpoints) {",
       "\t\t\t\tif eps := current(); false && len(eps) > 0 && !sameEndpoints(eps, rec.Endpoints) {")],
     "TestExposeRecordFollowsTheHostToANewAddress"),
    ("W2", "an expose refreshes its record every ttl/2 of wall-clock time, so also after a sleep",
     [("expose.go", "\t\t\tif now.Sub(published) >= refresh {", "\t\t\tif now.Sub(published) >= refresh && false {")],
     "TestExposeRecordIsPublishedAgainWhenTheMachineWakesUp"),
    ("W3", "only Tailscale ranges count as tailnet addresses",
     [("expose.go", 'netip.MustParsePrefix("100.64.0.0/10")', 'netip.MustParsePrefix("100.0.0.0/8")')],
     "TestTailnetAddressesAreThoseOfTailscaleRanges"),
    ("W4", "an unchanged address is not published again at each check",
     [("expose.go", "!sameEndpoints(eps, rec.Endpoints)", "true")],
     "TestExposeRecordFollowsTheHostToANewAddress"),
    ("W5", "the refresh is measured on the wall clock",
     [("expose.go", "exposeNow        = func() time.Time { return time.Now().Round(0) }", "exposeNow        = func() time.Time { return time.Now() }")],
     "TestExposeClockIsTheWallClock"),
    ("A1", "under a net_key a PING from a stranger is answered with a PING, so a configured peer gets our records",
     [("node_handlers.go", "\tif n.NetCipher != nil {\n\t\tn.probePeer(raddr)\n\t}\n", "")],
     "TestANodeThatKnowsUsOnlyAsAConfiguredPeerGetsOurRecords"),
    ("A2", "without a net_key a PING gets the PONG only",
     [("node_handlers.go", "\tif n.NetCipher != nil {\n\t\tn.probePeer(raddr)", "\tif true {\n\t\tn.probePeer(raddr)")],
     "TestAPingFromAStrangerIsAnsweredWithAPingUnderANetKeyOnly"),
    ("U1", "ipvp up on the ports of a running ipvp names it instead of the bare bind error",
     [("up.go", "\t\treturn upListenError(*ctrl, *metrics, err)\n", "\t\treturn err\n")],
     "TestUpStopsAtOnceWhenIpvpRunsAlready"),
    ("U2", "only a taken port is explained; other listen errors pass through",
     [("already.go", "\tif !errors.Is(err, syscall.EADDRINUSE) {\n", "\tif !errors.Is(err, syscall.EADDRINUSE) && false {\n")],
     "TestUpPassesOtherListenErrorsThrough"),
    ("U3", "a port held by an ipvp daemon is told apart from one held by another program",
     [("already.go", "\tif s, ok := runningDaemon(metrics); ok {\n", "\tif s, ok := runningDaemon(metrics); false && ok {\n")],
     "TestUpNamesTheDaemonThatHoldsItsPort"),
    ("U4", "a JSON reply without uptime_seconds is not taken for an ipvp daemon",
     [("already.go", " || s.UptimeSeconds == nil {\n", " {\n")],
     "TestAnyJSONServerIsNotTakenForADaemon"),
    ("U5", "an unspecified metrics host is asked on loopback",
     [("already.go", "host == \"\" || (ip != nil && ip.IsUnspecified())", "host == \"\" && ip == nil")],
     "TestAnyJSONServerIsNotTakenForADaemon"),
    ("U6", "ipvp doctor names a daemon already running on its metrics address",
     [("dx.go", "\tif d, running := runningDaemon(*metrics); running {\n", "\tif d, running := runningDaemon(*metrics); false && running {\n")],
     "TestDoctorNamesARunningDaemon"),
    ("U7", "a node on every address refuses a port another program holds in IPv4 only (macOS)",
     [("already.go", "\t\tif errors.Is(err, syscall.EADDRINUSE) {\n", "\t\tif false && errors.Is(err, syscall.EADDRINUSE) {\n")],
     "TestANodeOnEveryAddressRefusesAPortHeldInIPv4"),
    # a record travels in one datagram
    ("F1", "endpoints the user listed that do not fit are refused",
     [("fit.go", "\tif len(out) > 0 {\n\t\tkept :=", "\tif false {\n\t\tkept :=")],
     "TestListedEndpointsThatDoNotFitAreRefused"),
    ("F2", "found endpoints are cut until the record fits a datagram",
     [("fit.go", "\t\tif size <= MaxDatagram {\n", "\t\tif size <= MaxDatagram || true {\n")],
     "TestFoundEndpointsAreCutToFit"),
    ("F3", "the FIND_RECORD answer, not only the STORE, has to fit",
     [("fit.go", "\tif len(answer) > len(store) {\n", "\tif len(answer) > len(store) && false {\n")],
     "TestTheFindRecordAnswerHasToFitToo"),
    ("F4", "more found addresses than a record carries are cut to the max",
     [("fit.go", "\tkeep := min(len(all), MaxEndpoints)\n", "\tkeep := len(all)\n")],
     "TestMoreFoundAddressesThanARecordCarriesAreCutToTheMax"),
    ("F5", "the refresh compares found addresses with found ones, not with the cut list",
     [("expose.go", "\t\tif _, _, err := storeFitted(node, rec, priv, &note); err != nil {\n",
       "\t\tif _, kept, err := storeFitted(node, rec, priv, &note); err != nil || func() bool { rec.Endpoints = kept; return false }() {\n")],
     "TestACutRecordIsNotPublishedAgainAtEveryLook"),
    # full tables make room instead of refusing (open networks)
    ("C1", "a full zone revocation table makes room for a new revocation",
     [("cache.go", "maxZoneRevocations && !c.makeRoomForRevocationLocked(now) {", "maxZoneRevocations {")],
     "TestAFullZoneRevocationTableMakesRoomForANewOne"),
    ("C2", "a revocation that cuts a cached record is kept",
     [("cache_evict.go", "\t\tif cuts[k] {\n\t\t\tcontinue\n\t\t}\n", "")],
     "TestARevocationThatCutsACachedRecordIsKept"),
    ("C3", "a zone revocation older than every delegation it cuts is refused",
     [("cache_evict.go", "\treturn now.Unix() > zr.IssuedAt+int64(zoneRevocationLife/time.Second)\n", "\treturn false\n")],
     "TestAZoneRevocationExpiresWithTheDelegationsItCuts"),
    ("C4", "an expired zone revocation stops cutting",
     [("cache.go", "\t\tif ok && !zoneRevocationExpired(e.ZR, time.Now()) {", "\t\tif ok {")],
     "TestAZoneRevocationExpiresWithTheDelegationsItCuts"),
    ("C5", "Prune drops expired zone revocations",
     [("cache.go", "\t\tif zoneRevocationExpired(e.ZR, now) {\n\t\t\tdelete(c.zoneRevokes, k)\n\t\t\tremoved++",
       "\t\tif false && zoneRevocationExpired(e.ZR, now) {\n\t\t\tdelete(c.zoneRevokes, k)\n\t\t\tremoved++")],
     "TestAZoneRevocationExpiresWithTheDelegationsItCuts"),
    ("C6", "a full record cache evicts instead of refusing",
     [("cache.go", "maxCacheEntries && !c.evictRecordLocked(now) {", "maxCacheEntries {")],
     "TestAFullRecordCacheEvictsTheOldestUnusedForeignRecord"),
    ("C7", "a record this node publishes is never evicted",
     [("cache_evict.go", "\t\tif e.Own || e.usedSince(since) {", "\t\tif e.usedSince(since) {")],
     "TestAFullRecordCacheEvictsTheOldestUnusedForeignRecord"),
    ("C8", "a record a lookup used lately is not evicted",
     [("cache_evict.go", "\t\tif e.Own || e.usedSince(since) {", "\t\tif e.Own || (e.usedSince(since) && false) {")],
     "TestAFullRecordCacheEvictsTheOldestUnusedForeignRecord"),
    ("C9", "a local lookup marks the record used",
     [("cache.go", "\t\treturn ServiceRecord{}, nil, false\n\t}\n\te.markUsed(now)\n", "\t\treturn ServiceRecord{}, nil, false\n\t}\n")],
     "TestAFullRecordCacheEvictsTheOldestUnusedForeignRecord"),
    ("C10", "a peer's lookup marks the record used",
     [("cache.go", "\t\treturn zrs, len(zrs) > 0\n\t}\n\te.markUsed(now)\n", "\t\treturn zrs, len(zrs) > 0\n\t}\n")],
     "TestAFullRecordCacheEvictsTheOldestUnusedForeignRecord"),
    ("C11", "the node stores what it publishes as its own",
     [("node.go", "n.Cache.PutOwn(rawEnv, time.Now())", "n.Cache.Put(rawEnv, time.Now())")],
     "TestAFullRecordCacheEvictsTheOldestUnusedForeignRecord"),
    ("C12", "a refresh keeps the mark of the last lookup",
     [("cache.go", "\t\tif prev.used != nil {\n", "\t\tif false && prev.used != nil {\n")],
     "TestALookupMarkSurvivesARefresh"),
    # a lookup that misses asks the relay group and the multicast groups
    ("Q1", "a miss is asked across the relay",
     [("lookup.go", "\tn.sendViaRelay(f)\n\tif n.McastConn", "\tif n.McastConn")],
     "TestAMissIsAskedAcrossTheRelay"),
    ("Q2", "a query through the relay needs no token",
     [("node_handlers.go", "\tif n.RequireToken && !viaRelay && !n.checkChallengeToken(", "\tif n.RequireToken && !n.checkChallengeToken(")],
     "TestAMissIsAskedAcrossTheRelay"),
    ("Q3", "an answer to a lookup under way is stored",
     [("lookup.go", "\tif !n.lookupsUnderWay() {\n", "\tif true {\n")],
     "TestAMissIsAskedAcrossTheRelay"),
    ("Q4", "through the relay only a member that holds the record answers",
     [("node_handlers.go", "\t\tif viaRelay {\n", "\t\tif false && viaRelay {\n")],
     "TestAMissIsAskedAcrossTheRelay"),
    ("Q5", "the resolver waits for a peer that answers late",
     [("resolver.go", "(len(rs.queue) == 0 && !rs.patient())", "len(rs.queue) == 0")],
     "TestTheResolverWaitsForAPeerThatAnswersLate"),
    # the library entry points of the iOS app
    ("B1", "an embedded command prints to the app's log",
     [("embed.go", "\tos.Stdout, os.Stderr = f, f\n", "\n")],
     "TestTheAppsHomeAndLogAreSetUp"),
    ("B2", "an embedded command keeps its files under the app's home",
     [("embed.go", "\tif err := os.Setenv(\"HOME\", home); err != nil {", "\tif err := error(nil); err != nil {")],
     "TestTheAppsHomeAndLogAreSetUp"),
    ("B3", "an empty command line from the app is refused",
     [("embed.go", "\tif len(args) == 0 {\n\t\treturn nil, nil, errors.New(\"no command\")\n\t}\n", "")],
     "TestTheAppsCommandLineIsReadAsJSON"),
    # ipvp up stops as a whole and can start again in the same process
    ("B4", "up ends its bridges when the control loop ends",
     [("up.go", "\tend()\n\twg.Wait()\n", "\twg.Wait()\n")],
     "TestUpEndsWhenItsControlSocketFails"),
    ("B6", "a second start of up is refused",
     [("embed.go", "\t\tdefault:\n\t\t\treturn errUpRuns\n", "\t\tdefault:\n")],
     "TestUpStopsAndStartsAgainOnTheSamePorts"),
    ("B7", "up says that its control loop ended",
     [("up.go", "\tif !stopped {\n", "\tif false && !stopped {\n")],
     "TestUpEndsWhenItsControlSocketFails"),
    # a configured seed is admitted on its first answer and when it comes back
    ("N1", "a seed's first answer admits it and sends it the cache",
     [("kbuckets.go", "\tback := pi.seen.IsZero() || now.Sub(pi.seen) > peerDeadAfter\n", "\tback := false\n")],
     "TestNodesThatAreEachOthersConfiguredPeersGetTheirRecordsAtOnce|TestASeedIsAdmittedOnItsFirstAnswerAndWhenItComesBack"),
    ("N2", "a seed that comes back after peerDeadAfter is admitted again",
     [("kbuckets.go", "\tback := pi.seen.IsZero() || now.Sub(pi.seen) > peerDeadAfter\n", "\tback := pi.seen.IsZero()\n")],
     "TestASeedIsAdmittedOnItsFirstAnswerAndWhenItComesBack"),
]


def go_test(target):
    """Run the guarding test or fuzz target; return (failed, output)."""
    if target.startswith("fuzz:"):
        name = target[len("fuzz:"):]
        cmd = ["go", "test", "-count=1", "-run", "^$", "-fuzz", f"^{name}$", "-fuzztime", FUZZ_TIME, "."]
    else:
        cmd = ["go", "test", "-count=1", "-run", f"^({target})$", "."]
    r = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=600)
    out = r.stdout + r.stderr
    return r.returncode != 0 and "--- FAIL" in out, out


def fuzz_files():
    root = pathlib.Path("testdata/fuzz")
    return {p for p in root.rglob("*") if p.is_file()} if root.exists() else set()


def drop_new_fuzz_inputs(before):
    for p in fuzz_files() - before:
        p.unlink()
    for d in sorted(pathlib.Path("testdata").rglob("*"), reverse=True) if pathlib.Path("testdata").exists() else []:
        if d.is_dir() and not any(d.iterdir()):
            d.rmdir()
    if pathlib.Path("testdata").exists() and not any(pathlib.Path("testdata").iterdir()):
        pathlib.Path("testdata").rmdir()


def first_failure(out):
    """The first assertion message, or the panic, so a wrong reason is visible."""
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("panic:") or "_test.go:" in s:
            return s[:150]
    return "(no assertion line)"


def run_case(case):
    _, _, edits, target = case
    originals = {}
    for f, old, new in edits:
        p = pathlib.Path(f)
        if f not in originals:
            originals[f] = p.read_text()
        src = p.read_text()
        if src.count(old) != 1:
            for g, s in originals.items():
                pathlib.Path(g).write_text(s)
            return f"PATCH NOT APPLICABLE in {f} ({src.count(old)} matches)", False
        p.write_text(src.replace(old, new, 1))
    before = fuzz_files()
    try:
        failed, out = go_test(target)
    finally:
        for f, s in originals.items():
            pathlib.Path(f).write_text(s)
        drop_new_fuzz_inputs(before)
    if "build failed" in out or "[setup failed]" in out:
        return "MUTATION DOES NOT COMPILE", False
    if failed:
        return "fails as required: " + first_failure(out), True
    return "STILL PASSES (weak test)", False


def main(argv):
    if "--list" in argv:
        for cid, what, _, target in CASES:
            print(f"{cid:4} {what}  [{target}]")
        return 0
    wanted = set(argv)
    cases = [c for c in CASES if not wanted or c[0] in wanted]
    unknown = wanted - {c[0] for c in CASES}
    if unknown:
        print(f"unknown case ids: {sorted(unknown)}")
        return 2
    if subprocess.run(["git", "diff", "--quiet"], check=False).returncode != 0:
        print("work tree has changes: commit or stash them first")
        return 2

    # Fuzz targets run here on their seeds only, as in an ordinary `go test`.
    tests = sorted({c[3].removeprefix("fuzz:") for c in cases})
    failed, out = go_test("|".join(tests))
    if failed or "\nok " not in "\n" + out:
        print("the guarding tests do not pass on the intact tree:\n" + out[-2000:])
        return 1
    print(f"baseline: {len(tests)} guarding tests pass on the intact tree")

    passed = 0
    for case in cases:
        # speedup-ignore: SPD-IO-003 every case mutates the shared work tree: no batching, no parallel runs
        verdict, good = run_case(case)
        passed += good
        print(f"{case[0]:4} {case[1]}: {verdict}")

    if subprocess.run(["git", "diff", "--quiet"], check=False).returncode != 0:
        print("WORK TREE NOT RESTORED: inspect git diff")
        return 1
    print(f"{passed}/{len(cases)} break-tests failed as required; work tree restored")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
