
import crypto from "node:crypto";

const ALLOWED_GUILD_ID = "1576964747893547130";

function getSession(req) {
  const cookies = Object.fromEntries(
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

  const session = cookies.stellar_session;
  const secret = process.env.SESSION_SECRET;

  if (!session || !secret) return null;

  const [payload, signature] = session.split(".");
  if (!payload || !signature) return null;

  const expected = crypto
    .createHmac("sha256", secret)
    .update(payload)
    .digest("base64url");

  const receivedBuffer = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expected);

  if (
    receivedBuffer.length !== expectedBuffer.length ||
    !crypto.timingSafeEqual(receivedBuffer, expectedBuffer)
  ) {
    return null;
  }

  try {
    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString()
    );

    if (!data.user?.id || data.expires < Date.now()) {
      return null;
    }

    return data.user;
  } catch {
    return null;
  }
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      error: "Method not allowed."
    });
  }

  const user = getSession(req);

  if (!user) {
    return res.status(401).json({
      error: "You must log in with Discord first."
    });
  }

  const supabaseUrl = process.env.SUPABASE_URL;
  const supabaseKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!supabaseUrl || !supabaseKey) {
    console.error("Supabase environment variables are missing.");

    return res.status(500).json({
      error: "Database configuration is missing."
    });
  }

  const endpoint =
    `${supabaseUrl.replace(/\/$/, "")}/rest/v1/verification_requests`;

  const headers = {
    apikey: supabaseKey,
    Authorization: `Bearer ${supabaseKey}`,
    "Content-Type": "application/json"
  };

  try {
    // Check for an existing pending request
    const existingResponse = await fetch(
      `${endpoint}?select=id&discord_user_id=eq.${encodeURIComponent(user.id)}&guild_id=eq.${ALLOWED_GUILD_ID}&status=eq.pending`,
      { headers }
    );

    if (!existingResponse.ok) {
      const details = await existingResponse.text();

      console.error(
        "Supabase GET error:",
        existingResponse.status,
        details
      );

      return res.status(500).json({
        error: "Unable to check existing requests.",
        details: details
      });
    }

    const existing = await existingResponse.json();

    if (existing.length > 0) {
      return res.status(409).json({
        error: "You already have a pending verification request."
      });
    }

    // Create verification request
    const insertResponse = await fetch(endpoint, {
      method: "POST",
      headers: {
        ...headers,
        Prefer: "return=minimal"
      },
      body: JSON.stringify({
        discord_user_id: user.id,
        guild_id: ALLOWED_GUILD_ID
      })
    });

    if (!insertResponse.ok) {
      const details = await insertResponse.text();

      console.error(
        "Supabase INSERT error:",
        insertResponse.status,
        details
      );

      return res.status(500).json({
        error: "Unable to create verification request.",
        details: details
      });
    }

    return res.status(201).json({
      success: true,
      message: "Verification request submitted successfully."
    });

  } catch (error) {
    console.error("Verification request error:", error);

    return res.status(500).json({
      error: "An unexpected error occurred."
    });
  }
}
