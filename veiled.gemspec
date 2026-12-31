require_relative "lib/veiled/version"

Gem::Specification.new do |spec|
  spec.name = "veiled"
  spec.version = Veiled::VERSION
  spec.authors = ["Veiled"]
  spec.email = ["dev@veiled.lol"]

  spec.summary = "Official Ruby 3.2+ Bot API v10 & Gateway v10 SDK for Veiled"
  spec.description = "Zero-dependency Ruby 3.2+ SDK for Veiled REST API v10, Gateway v10 (zlib-stream), Ed25519 interaction verification, and drop-in discordrb compatibility."
  spec.homepage = "https://github.com/veiled-official/veiled.rb"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.2.0"

  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = "https://github.com/veiled-official/veiled.rb"
  spec.metadata["changelog_uri"] = "https://github.com/veiled-official/veiled.rb/blob/main/CHANGELOG.md"
  spec.metadata["documentation_uri"] = "https://veiled-official.github.io/veiled.rb/"

  spec.files = Dir.glob("{lib,examples,docs}/**/*") + %w[README.md CHANGELOG.md LICENSE veiled.gemspec]
  spec.require_paths = ["lib"]
end
