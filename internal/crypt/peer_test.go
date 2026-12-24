package crypt

import "testing"

func TestPeerKeyOwnership(t *testing.T) {
	client, err := ExportDataKeys(func(_ string, _ []byte, n int) ([]byte, error) {
		material := make([]byte, n)
		for i := range material {
			material[i] = byte(i)
		}
		return material, nil
	}, AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	client.PacketLimit = 17 // Exercise a limit distinct from the cipher default.
	t.Run("client", func(t *testing.T) {
		t.Parallel()
		if client.Send.ImplicitIV[0] != 64 || client.Receive.ImplicitIV[0] != 192 {
			t.Fatal("unexpected client orientation")
		}
	})
	t.Run("server", func(t *testing.T) {
		t.Parallel()
		server := client.Peer()
		if server.Send.ImplicitIV != client.Receive.ImplicitIV || server.Receive.ImplicitIV != client.Send.ImplicitIV ||
			server.PacketLimit != 17 {
			t.Fatal("peer orientation lost direction or packet limit")
		}
		server.Send.ImplicitIV[0] = 0
		if client.Receive.ImplicitIV[0] != 192 {
			t.Fatal("peer changed the client's implicit IV")
		}
	})
}
