
import crypto from "node:crypto";

export default async function handler(req, res) {
  const clientId = process.env.DISCORD_CLIENT_ID;
  const redirectUri = process.env.DISCORD_REDIRECT_URI;
  const secret = process.env.SESSION_SECRET;

  if (!clientId || !redirectUri || !secret) {
    return res.status(500).send("Discord configuration is incomplete.");
  }

  const payload = Buffer.from(JSON.stringify({
    nonce: crypto.randomBytes(32).toString("hex"),
    expires: Date.now() + 5 * 60 * 1000
  })).toString("base64url");

  const signature = crypto
    .createHmac("sha256", secret)
    .update(payload)
    .digest("base64url");

  const state = `${payload}.${signature}`;

  const discordUrl = new URL("https://discord.com/oauth2/authorize");

  discordUrl.searchParams.set("client_id", clientId);
  discordUrl.searchParams.set("redirect_uri", redirectUri);
  discordUrl.searchParams.set("response_type", "code");
  discordUrl.searchParams.set("scope", "identify");
  discordUrl.searchParams.set("state", state);

  res.setHeader("Cache-Control", "no-store");

  return res.redirect(302, discordUrl.toString());
}
