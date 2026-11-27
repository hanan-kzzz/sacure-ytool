// Netlify serverless function — handles POST /api/login
// Credentials for lab testing (same as server.py)
const SERVER_USERNAME = "admin";
const SERVER_PASSWORD = "admin123";

exports.handler = async (event) => {
  // Only allow POST
  if (event.httpMethod !== "POST") {
    return {
      statusCode: 405,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Method not allowed" }),
    };
  }

  try {
    const { username, password } = JSON.parse(event.body || "{}");
    const user = (username || "").trim().toLowerCase();

    if (user === SERVER_USERNAME.toLowerCase() && password === SERVER_PASSWORD) {
      return {
        statusCode: 200,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "success", message: "Login successful" }),
      };
    } else {
      return {
        statusCode: 401,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "error", message: "Invalid username or password" }),
      };
    }
  } catch (err) {
    return {
      statusCode: 400,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Invalid JSON" }),
    };
  }
};
