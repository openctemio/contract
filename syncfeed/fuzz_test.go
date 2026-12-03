package syncfeed

import (
	"testing"
	"time"
)

func FuzzOpen(f *testing.F) {
	edge, plat := newParty(f), newParty(f)
	l := link(f)
	a := Address{Kind: KindPage, Link: l, Seq: 1}
	f.Add(seal(f, edge, plat, a, [32]byte{}, []byte("x"), t0))
	f.Add([]byte("OCSF\x01\x01\x00\x01"))
	keys, peer := []*DecryptionKey{plat.dec}, pin(f, edge)
	f.Fuzz(func(t *testing.T, obj []byte) {
		_, _ = Open(keys, peer, a, obj)
	})
}

func FuzzDecodePage(f *testing.F) {
	b, _ := EncodePage(&Page{Rev: 1, Mode: "delta", Source: SourceInfo{ID: "openctem.sensor", Version: "1"}})
	f.Add(b)
	f.Add(gz(f, []byte(`{"rev":1,"mode":"snapshot","snapshot":{"id":"00000000000000000000000000000000","part":1},"reports":[{}],"source":{"id":"x"}}`)))
	f.Fuzz(func(t *testing.T, body []byte) {
		_, _ = DecodePage(body)
		_, _ = DecodeScope(body, t0)
	})
}

func FuzzOpenOffer(f *testing.F) {
	plat := newParty(f)
	code, _ := NewPairingCode()
	obj, _ := SealOffer(code, plat.sign, Offer{Link: link(f).String(), SignKey: plat.sign.Public(), EncKey: plat.dec.Public().Bytes(), ExpiresAt: t0.Add(time.Minute)})
	f.Add(obj)
	f.Fuzz(func(t *testing.T, obj []byte) {
		_, _ = OpenOffer(code, obj, t0)
	})
}
