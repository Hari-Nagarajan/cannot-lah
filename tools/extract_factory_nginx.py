"""Extract only the pinned factory nginx init from the pinned local firmware.

The format reader is deliberately limited to the image's XZ SquashFS shape.
Format reference: https://dr-emann.github.io/squashfs/squashfs.html
"""

import argparse
import hashlib
import lzma
from pathlib import Path
import struct
import tarfile


FIRMWARE_SHA256 = "320902010e976ce82843b121569913c4b1b2727df3a6ffbd0b2390a828c1e750"
INIT_SHA256 = "4b002d05d2f2c31e56ae29057e7b7d96a916398399c179c906ae9aecbfdc2340"
ROOT_MEMBER = "sysupgrade-glinet_gl-mt3000/root"
ROOT_SIZE = 70511616


def sha(data):
    return hashlib.sha256(data).hexdigest()


def word(data, offset, kind):
    return struct.unpack_from("<" + kind, data, offset)[0]


class PinnedSquashfs:
    def __init__(self, image):
        if len(image) != ROOT_SIZE or image[:4] != b"hsqs":
            raise ValueError("unexpected SquashFS image")
        if word(image, 28, "H") != 4 or word(image, 30, "H") != 0:
            raise ValueError("unexpected SquashFS version")
        if word(image, 20, "H") != 4 or word(image, 12, "I") != 262144:
            raise ValueError("unexpected SquashFS compression or block size")
        self.image = image
        self.block_size = 262144
        self.root = word(image, 32, "Q")
        self.inodes = word(image, 64, "Q")
        self.directories = word(image, 72, "Q")
        self.fragments = word(image, 80, "Q")
        if not 96 < self.inodes < self.directories < self.fragments < len(image):
            raise ValueError("unexpected SquashFS table layout")

    def metadata(self, position):
        header = word(self.image, position, "H")
        size = header & 0x7fff
        if not 0 < size <= 8192 or position + size + 2 > len(self.image):
            raise ValueError("invalid metadata block")
        block = self.image[position + 2:position + 2 + size]
        if not header & 0x8000:
            block = lzma.decompress(block)
        if len(block) > 8192:
            raise ValueError("metadata block expanded too far")
        return block, position + 2 + size

    def stream(self, base, relative, offset, size):
        if not 0 <= offset < 8192 or not 0 <= size <= 65536:
            raise ValueError("invalid metadata stream bounds")
        position = base + relative
        result = bytearray()
        while len(result) < size:
            block, position = self.metadata(position)
            result += block[offset:offset + size - len(result)]
            offset = 0
        return bytes(result)

    def inode(self, reference):
        relative, offset = reference >> 16, reference & 0xffff
        kind = word(self.stream(self.inodes, relative, offset, 2), 0, "H")
        data = self.stream(self.inodes, relative, offset, 40 if kind == 8 else 32)
        return kind, data

    def listing(self, reference):
        kind, data = self.inode(reference)
        if kind == 1:
            block_index, _links, size, block_offset, _parent = struct.unpack_from("<IIHHI", data, 16)
        elif kind == 8:
            _links, size, block_index, _parent, _index_count, block_offset, _xattr = struct.unpack_from(
                "<4I2HI", data, 16)
        else:
            raise ValueError("expected a directory inode")
        if size < 3:
            raise ValueError("invalid directory size")
        raw = self.stream(self.directories, block_index, block_offset, size - 3)
        entries = {}
        position = 0
        while position < len(raw):
            if position + 12 > len(raw):
                raise ValueError("short directory header")
            count, start, _number = struct.unpack_from("<III", raw, position)
            position += 12
            if count > 255:
                raise ValueError("too many directory entries")
            for _ in range(count + 1):
                if position + 8 > len(raw):
                    raise ValueError("short directory entry")
                inode_offset, _delta, _kind, name_size = struct.unpack_from("<HhHH", raw, position)
                position += 8
                if name_size > 255 or position + name_size + 1 > len(raw):
                    raise ValueError("invalid directory name")
                name = raw[position:position + name_size + 1].decode("utf-8")
                position += name_size + 1
                if name in entries:
                    raise ValueError("duplicate directory name")
                entries[name] = (start << 16) | inode_offset
        return entries

    def file(self, reference):
        kind, data = self.inode(reference)
        if kind != 2:
            raise ValueError("expected a basic file inode")
        start, fragment, offset, length = struct.unpack_from("<4I", data, 16)
        if not 0 < length <= 65536:
            raise ValueError("small file size unsupported")
        block_count = ((length + self.block_size - 1) // self.block_size
                       if fragment == 0xffffffff else length // self.block_size)
        if block_count:
            raise ValueError("small file unexpectedly uses data blocks")
        fragment_position = word(self.image, self.fragments + (fragment * 16 // 8192) * 8, "Q")
        fragment_meta, _ = self.metadata(fragment_position)
        frag_start, frag_size, _unused = struct.unpack_from(
            "<QII", fragment_meta, fragment * 16 % 8192)
        stored = frag_size & 0xffffff
        if not 0 < stored <= self.block_size or frag_start + stored > self.inodes:
            raise ValueError("invalid file fragment")
        block = self.image[frag_start:frag_start + stored]
        if not frag_size & 0x1000000:
            block = lzma.decompress(block)
        if len(block) > self.block_size or offset + length > len(block):
            raise ValueError("invalid file fragment extent")
        return block[offset:offset + length]

    def nginx_init(self):
        data = self.read_small_file("etc/init.d/nginx")
        if sha(data) != INIT_SHA256:
            raise ValueError("factory init digest mismatch")
        return data

    def read_small_file(self, path):
        reference = self.root
        for component in path.split("/"):
            if not component or component in (".", ".."):
                raise ValueError("invalid image path")
            entries = self.listing(reference)
            if component not in entries:
                raise ValueError("image path missing")
            reference = entries[component]
        return self.file(reference)


def extract(firmware, output):
    firmware = Path(firmware)
    output = Path(output)
    if firmware.is_symlink() or not firmware.is_file():
        raise ValueError("firmware missing or symlink")
    with firmware.open("rb") as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
        if digest.hexdigest() != FIRMWARE_SHA256:
            raise ValueError("unexpected firmware digest")
    with tarfile.open(firmware, "r:") as archive:
        member = archive.getmember(ROOT_MEMBER)
        if not member.isfile() or member.size != ROOT_SIZE:
            raise ValueError("unexpected root image member")
        image = archive.extractfile(member).read()
    data = PinnedSquashfs(image).nginx_init()
    if output.exists() or output.is_symlink():
        if output.is_symlink() or output.read_bytes() != data:
            raise ValueError("existing factory init output differs")
    else:
        output.write_bytes(data)
        output.chmod(0o600)
    return sha(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--firmware", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(extract(args.firmware, args.output))


if __name__ == "__main__":
    main()
