/**
 * Policy: which host, which method, which path, which secret.
 *
 * Deny by default. A service rule is the only way a request can leave the broker
 * with a credential attached, and every part of the rule is checked before the
 * vault is opened. Hosts are exact strings; wildcards are deliberately not
 * supported, because `*.example.com` is an exfiltration path with extra steps.
 */

import { fail } from "../errors.js";
import type { BrokerPolicy, ServiceRule } from "./types.js";

export function findService(policy: BrokerPolicy, hostname: string): ServiceRule | undefined {
  const host = hostname.toLowerCase();
  return policy.services.find((service) =>
    service.hosts.some((allowed) => allowed.toLowerCase() === host),
  );
}

/** Plain name for a service rule, e.g. "Coolify read (z370n)" becomes "Coolify". */
export function plainServiceName(service: Pick<ServiceRule, "id" | "label">): string {
  const label = service.label.replace(/\s*\([^)]*\)\s*$/, "").trim();
  const stripped = label.replace(/\s+(read|write|call|access)$/i, "").trim();
  return stripped || service.id;
}

/** The verb used in readable activity rows for this service's allowed methods. */
export function plainServiceVerb(service: Pick<ServiceRule, "methods"> | undefined): string {
  const methods = service?.methods ?? ["GET"];
  return methods.every((method) => method === "GET" || method === "HEAD") ? "read" : "called";
}

/** One plain sentence the Agents page can show without exposing hosts and tokens. */
export function describeService(service: ServiceRule): string {
  if (service.description && service.description.trim() !== "") return service.description.trim();
  const methods = service.methods ?? ["GET"];
  const readOnly = methods.every((method) => method === "GET" || method === "HEAD");
  const paths = (service.pathPrefixes ?? ["/"]).join(", ");
  const ports = service.ports && service.ports.length > 0 ? `:${service.ports.join(",")}` : "";
  const hosts = service.hosts.join(", ");
  const action = readOnly ? "Read" : "Call";
  return `${action} ${plainServiceName(service)} (${methods.join(", ")} ${paths} on ${hosts}${ports})`;
}

/** Base URL for an agent tool call, using the first exact host and port on the rule. */
export function serviceBaseUrl(service: ServiceRule): string {
  const host = service.hosts[0] ?? "localhost";
  const port = service.ports?.[0];
  const scheme = service.protocol ?? (port === 443 ? "https" : "http");
  return `${scheme}://${host}${port === undefined ? "" : `:${port}`}`;
}

export function assertAllowed(params: {
  service: ServiceRule;
  method: string;
  pathname: string;
  port?: number;
}): void {
  const method = params.method.toUpperCase();
  const methods = params.service.methods ?? ["GET"];
  if (!methods.includes(method as (typeof methods)[number])) {
    fail("E903", `${method} is not allowed for ${params.service.id}`);
  }

  if (params.service.ports !== undefined && (params.port === undefined || !params.service.ports.includes(params.port))) {
    fail("E903", `port ${String(params.port ?? "default")} is not allowed for ${params.service.id}`);
  }

  const prefixes = params.service.pathPrefixes ?? ["/"];
  const path = params.pathname === "" ? "/" : params.pathname;
  if (!prefixes.some((prefix) => path.startsWith(prefix))) {
    fail("E903", `${path} is outside the allowed paths for ${params.service.id}`);
  }
}

/** Validate a policy at startup rather than discovering mistakes on first use. */
export function assertPolicyIsSane(policy: BrokerPolicy): void {
  const ids = new Set<string>();
  for (const service of policy.services) {
    if (ids.has(service.id)) fail("E806", `duplicate service id ${service.id}`);
    ids.add(service.id);
    if (service.hosts.length === 0) fail("E806", `service ${service.id} has no hosts`);
    if (service.protocol !== undefined && service.protocol !== "http" && service.protocol !== "https") {
      fail("E806", `service ${service.id}: protocol must be http or https`);
    }
    const hasSecret = service.secretId !== undefined;
    if (hasSecret && (service.secretScope === undefined || service.injectHeader === undefined)) {
      fail("E806", `service ${service.id}: secretScope and injectHeader are required with secretId`);
    }
    if (!hasSecret && (service.secretScope !== undefined || service.injectHeader !== undefined || service.injectPrefix !== undefined)) {
      fail("E806", `service ${service.id}: secret fields need secretId`);
    }
    if (service.ports !== undefined) {
      if (service.ports.length === 0 || service.ports.some((port) => !Number.isInteger(port) || port < 1 || port > 65535)) {
        fail("E806", `service ${service.id}: ports must be integers 1 to 65535`);
      }
    }
    for (const host of service.hosts) {
      if (host.includes("*")) {
        fail("E806", `service ${service.id}: wildcard hosts are not allowed (${host})`);
      }
      if (host.includes("/") || host.includes(":")) {
        fail("E806", `service ${service.id}: host must be a bare hostname (${host})`);
      }
    }
  }
}
