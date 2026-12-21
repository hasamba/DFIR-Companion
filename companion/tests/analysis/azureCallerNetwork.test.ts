import { describe, expect, it } from "vitest";
import { addressNetwork } from "../../src/analysis/azureCallerNetwork.js";

// The network an Azure caller's address belongs to (#3827, #3836): IPv4 /24, IPv6 /64 taken from the
// expanded address, so two spellings of one /64 agree and two compressed /64s never collide.
// Documentation ranges only (RFC 5737, RFC 3849).

describe("addressNetwork", () => {
  it("groups IPv4 by /24", () => {
    expect(addressNetwork("192.0.2.10")).toBe("192.0.2.0/24");
    expect(addressNetwork("192.0.2.200")).toBe("192.0.2.0/24");
    expect(addressNetwork("198.51.100.7")).not.toBe(addressNetwork("192.0.2.7"));
  });

  it("keeps two compressed IPv6 addresses from different /64s apart", () => {
    // 2001:db8::1:2:3:4 → 2001:db8:0:0:1:2:3:4 (/64 2001:db8:0:0)
    // 2001:db8::1:2:3:4:5 → 2001:db8:0:1:2:3:4:5 (/64 2001:db8:0:1)
    expect(addressNetwork("2001:db8::1:2:3:4")).not.toBe(addressNetwork("2001:db8::1:2:3:4:5"));
  });

  it("puts every spelling of one /64 in the same network", () => {
    const net = addressNetwork("2001:db8:0:1::1");
    expect(addressNetwork("2001:0DB8:0000:0001:0000:0000:0000:0002")).toBe(net);
    expect(addressNetwork("2001:db8:0:1:ffff::")).toBe(net);
    expect(addressNetwork("[2001:db8:0:1::9]")).toBe(net);
    expect(addressNetwork("2001:db8:0:1::9%eth0")).toBe(net);
    expect(net).toBe("2001:db8:0:1::/64");
  });

  it("reads an IPv4-mapped IPv6 address as its IPv4 /24", () => {
    expect(addressNetwork("::ffff:192.0.2.33")).toBe("192.0.2.0/24");
  });

  it("returns anything that is not an address as itself, lowercased", () => {
    expect(addressNetwork("Not-An-IP")).toBe("not-an-ip");
    expect(addressNetwork("2001:db8:::1")).toBe("2001:db8:::1");
  });
});
