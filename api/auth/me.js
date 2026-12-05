
import crypto from "node:crypto";

export default async function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).json({
      error: "Method not allowed."
    });
  }

  const secret = process.env.SESSION_SECRET;

  if (!secret) {
    return res.status(500).json({
      error: "Session configuration is missing."
    });
  }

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

  if (!session) {
    return res.status(401).json({
      authenticated: false,
      message: "You are not logged in."
    });
  }

  const [payload, signature] = session.split(".");

  if (!payload || !signature) {
    return res.status(401).json({
      authenticated: false,
      message: "Invalid session."
    });
  }

  const expectedSignature = crypto
    .createHmac("sha256", secret)
    .update(payload)
    .digest("base64url");

  const received = Buffer.from(signature);
  const expected = Buffer.from(expectedSignature);

  if (
    received.length !== expected.length ||
    !crypto.timingSafeEqual(received, expected)
  ) {
    return res.status(401).json({
      authenticated: false,
      message: "Invalid session signature."
    });
  }

  try {
    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString()
    );

    if (data.expires < Date.now()) {
      return res.status(401).json({
        authenticated: false,
        message: "Your session has expired."
      });
    }

    return res.status(200).json({
      authenticated: true,
      user: data.user
    });

  } catch {
    return res.status(401).json({
      authenticated: false,
      message: "Invalid session data."
    });
  }
}
