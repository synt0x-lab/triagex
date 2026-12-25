package outbound

import "net"

// SetResolver makes the client resolve names with r.
func (c *Client) SetResolver(r *net.Resolver) { c.dialer.Resolver = r }
