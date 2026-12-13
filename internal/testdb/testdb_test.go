package testdb

import (
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
)

func TestLocalPostgresPortBinding(t *testing.T) {
	for _, test := range []struct{ host, want string }{
		{"localhost", "127.0.0.1"},
		{"127.0.0.1", "127.0.0.1"},
		{"::1", "::1"},
		{"docker", ""},
		{"172.17.0.1", ""},
	} {
		t.Run(test.host, func(t *testing.T) {
			var config container.HostConfig
			bindLocalPostgres(&config, test.host)
			if test.want == "" {
				if config.PortBindings != nil {
					t.Fatal("overrode the runner's non-local Docker binding")
				}
				return
			}
			ports := config.PortBindings[network.MustParsePort("5432/tcp")]
			if len(ports) != 1 || ports[0].HostIP.String() != test.want || ports[0].HostPort != "" {
				t.Fatal("the disposable database needs a dynamic port on the selected loopback address")
			}
		})
	}
}
