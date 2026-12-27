export const STARTER = `version: 1
default: deny
servers:
  filesystem:
    command: npx # on macOS GUI apps, use an absolute path to npx
    args: ["-y", "@modelcontextprotocol/server-filesystem@2.6.0", "./workspace"]
    env_allow: [PATH, HOME] # HOME lets npx use ~/.npm cache
    tools:
      read_text_file:
        path_args: [path]
        args: [head, tail]
        allow: { paths: ["./workspace/**"] }
        deny: { paths: ["**/.ssh/**", "**/.env"] }
`;
