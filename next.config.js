const securityHeaders = [
  //stops other sites from showing our pages inside a frame (clickjacking)
  {key: 'X-Frame-Options', value: 'DENY'},
  {key: 'Content-Security-Policy', value: "frame-ancestors 'none'"},
  //the browser must use the file type we send instead of guessing one
  {key: 'X-Content-Type-Options', value: 'nosniff'},
  //other sites only see our domain, not the full page address, when someone follows a link
  {key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin'},
  //the site never uses these, so no script on it can ask for them
  {key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()'}
]

/** @type {import('next').NextConfig} */
const nextConfig = {
  //stops next dev from adding an AGENTS.md file to the repo
  agentRules: false,
  experimental: {agentUpgrade: false},
  //hides that the site runs on next.js
  poweredByHeader: false,
  async headers(){
    return [{source: '/:path*', headers: securityHeaders}]
  }
}

export default nextConfig