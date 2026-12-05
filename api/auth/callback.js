
import crypto from "node:crypto";

function verifyState(state, secret) {
  if (typeof state !== "string") return false;

  const parts = state.split(".");
  if (parts.length !== 2) return false;

  const [payload, receivedSignature] = parts;

  const expectedSignature = crypto
    .createHmac("sha256", secret)
    .update(payload)
    .digest("base64url");

  const received = Buffer.from(receivedSignature);
  const expected = Buffer.from(expectedSignature);

  if (
    received.length !== expected.length ||
    !crypto.timingSafeEqual(received, expected)
  ) {
    return false;
  }

  try {
    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );

    return (
      typeof data.nonce === "string" &&
      data.nonce.length === 64 &&
      typeof data.expires === "number" &&
      data.expires > Date.now()
    );
  } catch {
    return false;
  }
}

function createSession(user, secret) {
  const payload = Buffer.from(JSON.stringify({
    user: {
      id: user.id,
      username: user.username,
      global_name: user.global_name,
      avatar: user.avatar
    },
    expires: Date.now() + 7 * 24 * 60 * 60 * 1000
  })).toString("base64url");

  const signature = crypto
    .createHmac("sha256", secret)
    .update(payload)
    .digest("base64url");

  return `${payload}.${signature}`;
}

export default async function handler(req, res) {
  try {
    const code = req.query.code;
    const state = req.query.state;

    const clientId = process.env.DISCORD_CLIENT_ID;
    const clientSecret = process.env.DISCORD_CLIENT_SECRET;
    const redirectUri = process.env.DISCORD_REDIRECT_URI;
    const sessionSecret = process.env.SESSION_SECRET;

    if (!clientId || !clientSecret || !redirectUri || !sessionSecret) {
      return res.status(500).send("Configuration is incomplete.");
    }

    if (!verifyState(state, sessionSecret)) {
      return res.status(400).send("Security validation failed.");
    }

    if (!code || typeof code !== "string") {
      return res.status(400).send("Authorization code not received.");
    }

    const tokenResponse = await fetch(
      "https://discord.com/api/oauth2/token",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({
          client_id: clientId,
          client_secret: clientSecret,
          grant_type: "authorization_code",
          code,
          redirect_uri: redirectUri
        })
      }
    );

    if (!tokenResponse.ok) {
      console.error("Discord token exchange failed:", tokenResponse.status);
      return res.status(401).send("Discord authentication failed.");
    }

    const tokenData = await tokenResponse.json();

    const userResponse = await fetch(
      "https://discord.com/api/users/@me",
      {
        headers: {
          Authorization: `Bearer ${tokenData.access_token}`
        }
      }
    );

    if (!userResponse.ok) {
      return res.status(401).send("Unable to retrieve your Discord account.");
    }

    const user = await userResponse.json();
    const session = createSession(user, sessionSecret);

    res.setHeader("Cache-Control", "no-store");

    res.setHeader("Set-Cookie",
      `stellar_session=${session}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`
    );

    return res.redirect(302, "/");

  } catch (error) {
    console.error("OAuth callback error:", error);
    return res.status(500).send("An internal authentication error occurred.");
  }
}
