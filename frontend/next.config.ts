import type { NextConfig } from "next";

/** Upstream for /api rewrites (Docker service name on Coolify). */
function backendOrigin(): string {
  const internal = process.env.BACKEND_INTERNAL_URL?.replace(/\/$/, "");
  if (internal) return internal;
  const pub = process.env.NEXT_PUBLIC_API_URL?.replace(/\/$/, "");
  if (pub && pub !== "relative" && pub !== "/") return pub;
  return "http://127.0.0.1:8000";
}

const nextConfig: NextConfig = {
  async rewrites() {
    return [
      {
        source: "/api/:path*",
        destination: `${backendOrigin()}/api/:path*`,
      },
    ];
  },
};

export default nextConfig;
