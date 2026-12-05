
import crypto from "node:crypto";

function getCookies(req) {
  return Object.fromEntries(
    (req.headers.cookie || "")
      .split(";")
      .map(item => {
        const index = item.indexOf("=");
        if (index < 0) return null;

        return [
          item.slice(0, index).trim(),
          decodeURIComponent(item.slice(index + 1).trim())
        ];
      })
      .filter(Boolean)
  );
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
    const cookies = getCookies(req);
    const savedState = cookies.stellar_oauth_state;
    const receivedState = req.query.state;
    const code = req.query.code;

    if (!savedState || !receivedState) {
      return res.status(400).send("Security validation failed.");
    }

    const received = String(receivedState);

    if (
      savedState.length !== received.length ||
      !crypto.timingSafeEqual(
        Buffer.from(savedState),
        Buffer.from(received)
      )
    ) {
      return res.status(400).send("Security validation failed.");
    }

    if (!code) {
      return res.status(400).send("Authorization code not received.");
    }

    const clientId = process.env.DISCORD_CLIENT_ID;
    const clientSecret = process.env.DISCORD_CLIENT_SECRET;
    const redirectUri = process.env.DISCORD_REDIRECT_URI;
    const sessionSecret = process.env.SESSION_SECRET;

    if (!clientId || !clientSecret || !redirectUri || !sessionSecret) {
      return res.status(500).send("Configuration is incomplete.");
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

    res.setHeader("Set-Cookie", [
      "stellar_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
      `stellar_session=${session}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`
    ]);

    return res.redirect(302, "/");

  } catch (error) {
    console.error("OAuth callback error:", error);
    return res.status(500).send("An internal authentication error occurred.");
  }
}
