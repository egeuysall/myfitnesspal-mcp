import { Container, getContainer, type OutboundHandlerContext } from "@cloudflare/containers";

export { ContainerProxy } from "@cloudflare/containers";

interface Env {
  MFP: DurableObjectNamespace<MfpContainer>;
  MFP_MCP_PASSWORD?: string;
  MFP_COOKIE_SEED?: string;
  MFP_USERNAME?: string;
}

const STATE_FILES = new Set(["cookies.json", "oauth.json", "data.db", "seed.sha256"]);
// A Durable Object value tops out at 2 MB.
const CHUNK_BYTES = 1024 * 1024;
// Anything else gets a 404 here, so scanners don't keep the container awake.
const SERVED = /^\/(mcp|authorize|token|register|revoke|login|\.well-known\/oauth-[a-z-]+(\/mcp)?)$/;

export class MfpContainer extends Container<Env> {
  defaultPort = 8484;
  sleepAfter = "30m";
  enableInternet = true;

  // Settings come from the Worker on every request: it sees a changed secret
  // right away, and a running container keeps the environment it booted with.
  async applySettings(settings: Record<string, string>): Promise<void> {
    this.envVars = settings;
    const encoded = new TextEncoder().encode(JSON.stringify(settings));
    const hashed = await crypto.subtle.digest("SHA-256", encoded);
    const digest = btoa(String.fromCharCode(...new Uint8Array(hashed)));
    await this.ctx.storage.put("origin", settings.MFP_MCP_PUBLIC_URL);
    if ((await this.ctx.storage.get<string>("settings")) === digest) return;
    if (this.ctx.container?.running) {
      // SIGTERM, so the state files get their last upload.
      await this.stop();
      for (let waited = 0; this.ctx.container.running; waited++) {
        if (waited === 150) throw new Error("container did not stop");
        await scheduler.wait(200);
      }
    }
    await this.ctx.storage.put("settings", digest);
  }

  async savedOrigin(): Promise<string | undefined> {
    return this.ctx.storage.get<string>("origin");
  }

  async readState(name: string): Promise<ArrayBuffer | null> {
    const count = await this.ctx.storage.get<number>(`state:${name}`);
    if (count === undefined) return null;
    const parts: ArrayBuffer[] = [];
    for (let index = 0; index < count; index++) {
      const part = await this.ctx.storage.get<ArrayBuffer>(`state:${name}:${index}`);
      if (!part) throw new Error(`missing chunk ${index} of ${name}`);
      parts.push(part);
    }
    return new Blob(parts).arrayBuffer();
  }

  async writeState(name: string, data: ArrayBuffer): Promise<void> {
    await this.ctx.storage.transaction(async (storage) => {
      const previous = (await storage.get<number>(`state:${name}`)) ?? 0;
      const count = Math.ceil(data.byteLength / CHUNK_BYTES);
      for (let index = 0; index < count; index++) {
        const chunk = data.slice(index * CHUNK_BYTES, (index + 1) * CHUNK_BYTES);
        await storage.put(`state:${name}:${index}`, chunk);
      }
      for (let index = count; index < previous; index++) {
        await storage.delete(`state:${name}:${index}`);
      }
      await storage.put(`state:${name}`, count);
    });
  }
}

// state.internal only resolves from inside the container; nothing public
// reaches this handler.
MfpContainer.outboundByHost = {
  "state.internal": async (request: Request, env: unknown, ctx: OutboundHandlerContext) => {
    const name = new URL(request.url).pathname.slice(1);
    if (!STATE_FILES.has(name)) return new Response("unknown file", { status: 404 });
    const namespace = (env as Env).MFP;
    const owner = namespace.get(namespace.idFromString(ctx.containerId));
    if (request.method === "PUT") {
      await owner.writeState(name, await request.arrayBuffer());
      return new Response(null, { status: 204 });
    }
    const data = await owner.readState(name);
    return data ? new Response(data) : new Response("not saved yet", { status: 404 });
  },
};

const worker = {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (!SERVED.test(url.pathname)) return new Response("Not found", { status: 404 });
    if (url.protocol !== "https:" && url.hostname !== "localhost") {
      return new Response("HTTPS required", { status: 400 });
    }
    if (!env.MFP_MCP_PASSWORD) {
      return new Response("Set the MFP_MCP_PASSWORD secret.", { status: 503 });
    }
    const owner = getContainer(env.MFP, "owner");
    await owner.applySettings({
      MFP_MCP_PASSWORD: env.MFP_MCP_PASSWORD,
      MFP_COOKIE_SEED: env.MFP_COOKIE_SEED ?? "",
      MFP_USERNAME: env.MFP_USERNAME ?? "",
      // From the request, so the config needs no account-specific hostname.
      MFP_MCP_PUBLIC_URL: url.origin,
    });
    return owner.fetch(request);
  },
};

export default {
  fetch: worker.fetch,
  // Wakes a sleeping container once a day; booting renews the cookie.
  async scheduled(_controller: ScheduledController, env: Env): Promise<void> {
    const origin = await getContainer(env.MFP, "owner").savedOrigin();
    if (origin) await worker.fetch(new Request(`${origin}/mcp`), env);
  },
};
