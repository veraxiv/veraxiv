package runtimeconfig

import "testing"

func modelConfig() Configuration {
	return Configuration{TenantID: "tenant-a", ProfileID: "profile-a", PrincipalID: "worker-a", InstanceID: "run-a", Implementation: "OPENAI_DECISIONS", IdentityOwner: 21001,
		IdentitySocket: "/run/identity/socket", TrustPath: "/run/config/trust.json", QueryBinary: "/usr/bin/query", CheckBinary: "/usr/bin/check",
		AssertionSource: &AssertionSource{SocketPath: "/run/broker/socket", OwnerUID: 21040, SocketGID: 21041, QueryBinary: "/usr/bin/assertion-query"}}
}
func TestOriginalSourceConfiguration(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Configuration)
		valid  bool
	}{
		{"fixed broker", func(*Configuration) {}, true},
		{"mixed read file", func(c *Configuration) { c.ReadAssertionFile = "/run/token" }, false},
		{"mixed ack file", func(c *Configuration) { c.AckAssertionFile = "/run/token" }, false},
		{"mixed health file", func(c *Configuration) { c.HealthAssertionFile = "/run/token" }, false},
		{"root broker", func(c *Configuration) { c.AssertionSource.OwnerUID = 0 }, false},
		{"root group", func(c *Configuration) { c.AssertionSource.SocketGID = 0 }, false},
		{"relative helper", func(c *Configuration) { c.AssertionSource.QueryBinary = "query" }, false},
		{"relative socket", func(c *Configuration) { c.AssertionSource.SocketPath = "socket" }, false},
		{"advisory cannot be decision", func(c *Configuration) { c.Implementation = "GENERAL_LLM_SUMMARY" }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			config := modelConfig()
			c.mutate(&config)
			client, err := NewModel(config)
			if (err == nil) != c.valid {
				t.Fatalf("valid=%v err=%v", c.valid, err)
			}
			if c.valid && !client.HealthConfigured() {
				t.Fatal("broker health proof source missing")
			}
		})
	}
}
