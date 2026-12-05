
import crypto from "node:crypto";

export default async function handler(req, res) {
  const cookies = Object.fromEntries(
    (req.headers.cookie || "")
      .split(";")
      .map(cookie => cookie.trim().split("="))
      .filter(parts => parts.length === 2)
  );

  const savedState = cookies.stellar_oauth_state;
  const receivedState = req.query.state;
  const code = req.query.code;

  res.setHeader("Set-Cookie",
    "stellar_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
  );

  if (!savedState || !receivedState ||
      !crypto.timingSafeEqual(
        Buffer.from(savedState),
        Buffer.from(String(receivedState))
      )) {
    return res.status(400).send("Falha na validação de segurança.");
  }

  if (!code) {
    return res.status(400).send("Código de autorização não recebido.");
  }

  const clientId = process.env.DISCORD_CLIENT_ID;
  const clientSecret = process.env.DISCORD_CLIENT_SECRET;
  const redirectUri = process.env.DISCORD_REDIRECT_URI;

  if (!clientId || !clientSecret || !redirectUri) {
    return res.status(500).send("Configuração do Discord incompleta.");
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
    return res.status(401).send("Não foi possível autenticar com o Discord.");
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
    return res.status(401).send("Não foi possível obter sua conta Discord.");
  }

  const user = await userResponse.json();

  return res.status(200).json({
    message: "Login com Discord realizado!",
    user: {
      id: user.id,
      username: user.username,
      global_name: user.global_name,
      avatar: user.avatar
    }
  });
}

