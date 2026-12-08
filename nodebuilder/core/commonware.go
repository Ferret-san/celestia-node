package core

import (
	"context"

	"go.uber.org/fx"

	"github.com/celestiaorg/celestia-node/core"
	"github.com/celestiaorg/celestia-node/header"
)

// commonwareComponents makes the bridge attach Commonware finality proofs to the headers it
// constructs, when Config.CommonwareEndpoint is set.
func commonwareComponents(cfg *Config) fx.Option {
	if cfg.CommonwareEndpoint == "" {
		return fx.Options()
	}
	return fx.Options(
		fx.Provide(func(lc fx.Lifecycle) (*core.CommonwareLightClient, error) {
			client, err := core.NewCommonwareLightClient(cfg.CommonwareEndpoint)
			if err != nil {
				return nil, err
			}
			lc.Append(fx.Hook{OnStop: func(context.Context) error { return client.Close() }})
			return client, nil
		}),
		fx.Decorate(func(client *core.CommonwareLightClient, construct header.ConstructFn) header.ConstructFn {
			return core.CommonwareConstructFn(client, construct)
		}),
	)
}
