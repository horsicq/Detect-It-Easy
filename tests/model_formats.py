"""Generate tiny model files and check DiE's format results without downloading weights.

Dependencies: gguf==0.19.0, numpy==2.6.0, safetensors==0.8.0
Run: python tests/model_formats.py --diec PATH_TO_DIEC --db db
"""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import gguf
import numpy as np
from safetensors.numpy import load_file, save_file


def generate(folder):
    expected = {}
    for name, order in (("le", gguf.GGUFEndian.LITTLE), ("be", gguf.GGUFEndian.BIG),
                        ("array-le", gguf.GGUFEndian.LITTLE)):
        path = folder / ("weights-" + name + ".bin")
        writer = gguf.GGUFWriter(path, "llama", endianess=order)
        if name == "array-le":
            writer.add_array("test.values", [1, 2, 3])
            # Move the array ahead of the automatically inserted architecture string.
            writer.kv_data[0] = dict(reversed(writer.kv_data[0].items()))
        writer.add_tensor("weight", np.arange(8, dtype=np.float32).reshape(2, 4))
        writer.write_header_to_file()
        writer.write_kv_data_to_file()
        writer.write_tensors_to_file()
        writer.close()
        assert len(gguf.GGUFReader(path).tensors) == 1
        expected[path] = "GGUF"

    for name, tensors in (
        ("one", {"weight": np.arange(4, dtype=np.float32)}),
        ("mixed", {"bias": np.ones(3, dtype=np.int16), "weight": np.ones((3, 5), dtype=np.float16)}),
        ("unicode", {"слой": np.array([3], dtype=np.uint8)}),
        ("empty-tensor", {"empty": np.empty((0, 3), dtype=np.float32)}),
    ):
        path = folder / (name + ".bin")
        save_file(tensors, path, metadata={"source": "DiE"} if name == "mixed" else None)
        assert load_file(path).keys() == tensors.keys()
        expected[path] = "SafeTensors"

    path = folder / "large-header.bin"
    save_file({"weight": np.array(1.0)}, path, metadata={"description": "λ" * 40000})
    assert load_file(path)["weight"].item() == 1.0
    expected[path] = "SafeTensors"

    def negative(name, data):
        path = folder / name
        path.write_bytes(data)
        expected[path] = None

    def length_prefixed(header, data=b""):
        encoded = json.dumps(header).encode()
        return struct.pack("<Q", len(encoded)) + encoded + data

    valid = (folder / "weights-le.bin").read_bytes()
    negative("short.gguf", valid[:12])
    negative("magic-only.gguf", b"GGUF" + bytes(60))
    negative("unknown-version.bin", valid[:4] + struct.pack("<I", 99) + valid[8:])
    negative("no-key.bin", valid[:32] + bytes(96))
    array = (folder / "weights-array-le.bin").read_bytes()
    value = 36 + struct.unpack_from("<Q", array, 24)[0]
    negative("bad-element-type.bin", array[:value] + struct.pack("<I", 99) + array[value + 4:])
    negative("oversized-array.bin", array[:value + 4] + struct.pack("<Q", 100000) + array[value + 12:])
    negative("unrelated.safetensors", length_prefixed({"description": "shape dtype data_offsets"}))
    negative("text.json", b'{"a":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}')
    negative("no-data.bin", (folder / "one.bin").read_bytes()[:-1])
    negative("bad-header.bin", struct.pack("<Q", 100000) + b"{}")
    negative("bad-type.bin", length_prefixed({"a": {"dtype": "TEXT", "shape": [4], "data_offsets": [0, 4]}}, b"abcd"))
    negative("bad-size.bin", length_prefixed({"a": {"dtype": "F32", "shape": [2], "data_offsets": [0, 4]}}, b"abcd"))
    negative("invalid-json.bin", struct.pack("<Q", 15) + b'{"data_offsets"')
    negative("trailing-data.bin", (folder / "one.bin").read_bytes() + b"x")
    negative("overlap.bin", length_prefixed({
        "a": {"dtype": "U8", "shape": [3], "data_offsets": [0, 3]},
        "b": {"dtype": "U8", "shape": [2], "data_offsets": [2, 4]},
    }, b"abcd"))
    negative("gap.bin", length_prefixed({"a": {"dtype": "U8", "shape": [3], "data_offsets": [1, 4]}}, b"abcd"))
    return expected



def check(diec, db, folder, expected):
    proc = subprocess.run([diec, "-j", "-D", db, folder], capture_output=True, check=True, encoding="utf-8")
    # Directory scans print one filename and JSON document per file.
    output = proc.stdout.strip()
    decoder = json.JSONDecoder()
    while output:
        first_line, _, document = output.partition("\n")
        path = Path(first_line.rstrip(":"))
        result, offset = decoder.raw_decode(document.lstrip())
        output = document.lstrip()[offset:].strip()
        values = [item for record in result["detects"] for item in record["values"]
                  if item["name"] in ("GGUF", "SafeTensors")]
        name = expected.pop(path)
        got = [item["name"] for item in values]
        if got != ([name] if name else []):
            raise AssertionError(f"{path.name}: expected {name}, got {got}")
        if name == "GGUF":
            order = "Big-endian" if path.name == "weights-be.bin" else "Little-endian"
            if values[0]["version"] != "3" or order not in values[0]["info"]:
                raise AssertionError(values)
        print(f"PASS {path.name} ({name or 'negative'})")
    if expected:
        raise AssertionError(f"Missing files: {list(expected)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--diec", required=True, type=Path)
    parser.add_argument("--db", default=Path("db"), type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        check(args.diec.resolve(), args.db.resolve(), root, generate(root))
