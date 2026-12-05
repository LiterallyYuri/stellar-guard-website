
import crypto from "node:crypto";

export default async function handler(req, res) {
  const clientId = process.env.DISCORD_CLIENT_ID;
  const redirectUri = process.env.DISCORD_REDIRECT_URI;

  if (!clientId || !redirectUri) {
    return res.status(500).send("Configuração do Discord incompleta.");
  }

  const state = crypto.randomBytes(32).toString("hex");

  res.setHeader("Set-Cookie", [
    `stellar_oauth_state=${state}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=300`
  ]);

  const discordUrl = new URL("https://discord.com/oauth2/authorize");

  discordUrl.searchParams.set("client_id", clientId);
  discordUrl.searchParams.set("redirect_uri", redirectUri);
  discordUrl.searchParams.set("response_type", "code");
  discordUrl.searchParams.set("scope", "identify");
  discordUrl.searchParams.set("state", state);

  return res.redirect(302, discordUrl.toString());
}


