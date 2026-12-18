// Package routeevidence observes a host's admitted route and hook
// configuration and provides scoped Linux operations for admitted resources.
package routeevidence

import "github.com/AviaryDevs/solovey-platform/network/routeevidence/facts"

// ZapretTUNName is the reserved device name of the installed ingress profile.
const ZapretTUNName = facts.ZapretTUNName

// ZapretEgress is the value returned by the installed route observer.
type ZapretEgress = facts.ZapretEgress
