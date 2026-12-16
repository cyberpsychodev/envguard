// Example source file demonstrating envguard secret detection.
// Run: npm run demo:scan

export const config = {
  // Properly loaded from environment:
  port: Number(process.env.PORT || 3000),
  apiBaseUrl: process.env.API_BASE_URL,

  // Intentional demo leak caught by envguard (EG011 + EG100):
  fallbackDbUrl: 'postgres://demo_user:Sup3rS3cr3tP4ss!@db.internal:5432/demo',
  webhookSecret: 'k9X2mP7qR4vW8zB3nL6jF1hD5cT0yG9a',
};
