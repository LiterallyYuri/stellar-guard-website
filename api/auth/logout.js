
export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({
      error: "Method not allowed."
    });
  }

  res.setHeader("Set-Cookie", [
    "stellar_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
  ]);

  return res.status(200).json({
    success: true,
    message: "You have been logged out successfully."
  });
}
