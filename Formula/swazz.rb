class Swazz < Formula
  desc "Smart API Fuzzer for Swagger/OpenAPI specifications"
  homepage "https://github.com/SecH0us3/swazz"
  license "BUSL-1.1"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/SecH0us3/swazz/releases/download/v1.3.0/swazz-v1.3.0-darwin-arm64.tar.gz"
      sha256 "971748352526e665b260698415639b5691a75f244a4ad096327421d659fce259"
    else
      url "https://github.com/SecH0us3/swazz/releases/download/v1.3.0/swazz-v1.3.0-darwin-amd64.tar.gz"
      sha256 "9d72ad06c8e52d6e1a88fd90dfe86897ff363f6a9f40939258ac847b8fcc657a"
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/SecH0us3/swazz/releases/download/v1.3.0/swazz-v1.3.0-linux-arm64.tar.gz"
      sha256 "974412487b48ba76f306e31b47a92f619d7512c14e070ad4029ff27ca30b5d61"
    else
      url "https://github.com/SecH0us3/swazz/releases/download/v1.3.0/swazz-v1.3.0-linux-amd64.tar.gz"
      sha256 "02e1d99d71acf2df59bfad7dc78bf9632444024462e2fde342a61d38d47a289c"
    end
  end

  def install
    bin.install "swazz-engine"
    bin.install_symlink "swazz-engine" => "swazz"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/swazz-engine version")
    assert_match version.to_s, shell_output("#{bin}/swazz version")
  end
end
