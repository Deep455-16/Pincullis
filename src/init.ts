export const STARTER = `version: 1
default: deny
servers:
  filesystem:
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem@X.Y.Z", "./workspace"] # set an exact version
    env_allow: [PATH]
    tools:
      read_file:
        path_args: [path]
        allow: { paths: ["./workspace/**"] }
        deny: { paths: ["**/.ssh/**", "**/.env"] }
`;
