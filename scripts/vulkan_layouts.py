#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Writes crates/gbexec/src/vulkan/layouts.rs: what differs between Vulkan for 32-bit and for 64-bit programs of Windows.

usage: vulkan_layouts.py <vk.xml of Khronos' Vulkan-Docs> <layouts.rs>

A structure without addresses, sizes (size_t) and objects is the same for both, and an address in a 32-bit program is one in a 64-bit
program, too. So only the other structures are in the table, and the functions whose arguments are more than numbers and addresses.
"""

import re
import sys
import xml.etree.ElementTree as ET

# Their structures are in video.xml, and no driver for Direct3D needs them.
LEFT_OUT = re.compile(r"video|VK_KHR_portability|VK_NV_cuda|VK_NVX_binary_import|VK_LUNARG|VK_QNX|VK_OHOS|VK_ANDROID|VK_FUCHSIA|VK_GGP")

NUMBERS = {
    "char": 1, "int8_t": 1, "uint8_t": 1, "int16_t": 2, "uint16_t": 2, "int": 4, "int32_t": 4, "uint32_t": 4, "float": 4,
    "int64_t": 8, "uint64_t": 8, "double": 8, "DWORD": 4,
}
ADDRESSES = {"HINSTANCE", "HWND", "HMONITOR", "HANDLE", "LPCWSTR", "HDC", "SECURITY_ATTRIBUTES", "void"}


def for_vulkan(element):
    return "vulkan" in element.get("api", "vulkan").split(",")


class Registry:
    def __init__(self, path):
        self.root = ET.parse(path).getroot()
        self.types, self.aliases = {}, {}
        for one in self.root.find("types"):
            name = one.get("name") or one.findtext("name")
            if one.tag != "type" or not for_vulkan(one) or not name:
                continue
            if one.get("alias"):
                self.aliases[name] = one.get("alias")
            else:
                self.types[name] = one
        self.version = next(
            re.search(r"</name>\s*(\d+)", ET.tostring(one, "unicode")).group(1)
            for one in self.root.find("types")
            if one.findtext("name") == "VK_HEADER_VERSION"
        )
        self.find_values()
        self.find_offered()
        self.commands = {}
        for one in self.root.find("commands"):
            if for_vulkan(one):
                self.commands[one.get("name") or one.find("proto").findtext("name")] = one

    def find_values(self):
        self.values, self.wide_enums = {}, set()
        names = {}

        def add(one, number=None):
            name = one.get("name")
            if one.get("alias"):
                names.setdefault(name, one.get("alias"))
            elif one.get("value"):
                self.values.setdefault(name, self.number(one.get("value")))
            elif one.get("bitpos"):
                self.values.setdefault(name, 1 << int(one.get("bitpos")))
            elif one.get("offset"):
                value = 1000000000 + (int(one.get("extnumber") or number) - 1) * 1000 + int(one.get("offset"))
                self.values.setdefault(name, -value if one.get("dir") else value)

        for group in self.root.findall("enums"):
            if group.get("bitwidth") == "64":
                self.wide_enums.add(group.get("name"))
            for one in group.findall("enum"):
                add(one)
        for part in self.root.findall("feature"):
            for one in part.iter("enum"):
                add(one)
        for part in self.root.find("extensions"):
            for one in part.iter("enum"):
                add(one, part.get("number"))
        for name, other in names.items():
            while other in names:
                other = names[other]
            if other in self.values:
                self.values.setdefault(name, self.values[other])

    @staticmethod
    def number(text):
        text = text.strip("()").rstrip("ULFf")
        try:
            return int(text, 0)
        except ValueError:
            return text

    def find_offered(self):
        """The types and functions that 32-bit programs can have, and the extensions that they cannot"""
        self.offered_types, self.offered_commands, self.left_out = set(), [], []
        parts = [part for part in self.root.findall("feature") if for_vulkan(part)]
        for one in self.root.find("extensions"):
            if "vulkan" not in one.get("supported", "").split(","):
                continue
            if one.get("platform") not in (None, "win32") or LEFT_OUT.search(one.get("name")):
                self.left_out.append(one.get("name"))
            else:
                parts.append(one)
        for part in parts:
            for require in part.findall("require"):
                if not for_vulkan(require) or LEFT_OUT.search(require.get("depends", "")):
                    continue
                self.offered_types.update(self.real(one.get("name")) for one in require.findall("type"))
                self.offered_commands += [one.get("name") for one in require.findall("command")]

    def real(self, name):
        while name in self.aliases:
            name = self.aliases[name]
        return name


class Member:
    """A member of a structure or an argument of a function"""

    def __init__(self, registry, element):
        self.name = element.findtext("name")
        self.type = registry.real(element.findtext("type"))
        self.length = element.get("altlen") or element.get("len") or ""
        self.selector, self.selection = element.get("selector"), element.get("selection")
        self.stype = element.get("values")
        text = "".join(element.itertext()) if element.find("comment") is None else "".join(
            (part.text or "") + (part.tail or "") if part.tag != "comment" else (part.tail or "") for part in element
        )
        if element.find("comment") is not None:
            text = (element.text or "") + text
        self.stars = text.count("*")
        self.constant = text.strip().startswith("const")
        behind = text.split(self.name, 1)[1]
        self.dimensions = [
            int(size) if size.isdigit() else registry.values[size] for size in re.findall(r"\[(\w+)\]", behind)
        ]
        bits = re.search(r":\s*(\d+)", behind)
        self.bits = int(bits.group(1)) if bits else 0


class Layouts:
    def __init__(self, registry):
        self.registry = registry
        self.members, self.layouts, self.used = {}, {}, []

    def members_of(self, name):
        if name not in self.members:
            self.members[name] = [
                Member(self.registry, one) for one in self.registry.types[name].findall("member") if for_vulkan(one)
            ]
        return self.members[name]

    def kind(self, name):
        """number, wide number, size, address, object, structure or union"""
        if name in NUMBERS:
            return "number"
        if name == "size_t":
            return "size"
        if name in ADDRESSES or name.startswith("PFN_"):
            return "address"
        element = self.registry.types.get(name)
        category = element.get("category") if element is not None else None
        if category == "handle":
            return "object" if element.findtext("type") == "VK_DEFINE_HANDLE" else "number"
        if category in ("struct", "union"):
            return category
        if category in ("enum", "bitmask", "basetype"):
            return "address" if "*" in "".join(element.itertext()) else "number"
        if category == "funcpointer":
            return "address"
        raise ValueError(f"unknown type {name}")

    def number_bytes(self, name):
        if name in NUMBERS:
            return NUMBERS[name]
        element = self.registry.types[name]
        category = element.get("category")
        if category == "handle":
            return 8
        if category == "enum":
            return 8 if name in self.registry.wide_enums else 4
        inner = element.findtext("type")
        return self.number_bytes(self.registry.real(inner))

    def of_member(self, member, word):
        """Size and alignment"""
        if member.stars:
            size = align = word
        else:
            kind = self.kind(member.type)
            if kind == "number":
                size = align = self.number_bytes(member.type)
            elif kind in ("size", "address", "object"):
                size = align = word
            else:
                size, align, _ = self.of(member.type, word)
        for count in member.dimensions:
            size *= count
        return size, align

    def of(self, name, word):
        """Size, alignment and the places of the members"""
        if (name, word) not in self.layouts:
            at, most, places, bits = 0, 1, [], 0
            union = self.kind(name) == "union"
            size = 0
            for member in self.members_of(name):
                bytes_, align = self.of_member(member, word)
                most = max(most, align)
                if member.bits:
                    if not bits:
                        bits, start = 32, at
                        at += 4
                    bits -= member.bits
                    places.append(start)
                    continue
                bits = 0
                if union:
                    places.append(0)
                    size = max(size, bytes_)
                    continue
                at = -(-at // align) * align
                places.append(at)
                at += bytes_
            size = size if union else at
            self.layouts[name, word] = (-(-size // most) * most, most, places)
        return self.layouts[name, word]

    def differs(self, name):
        """Whether the driver cannot take this structure from a 32-bit program as it is"""
        if self.kind(name) == "union" and self.is_device_or_host_address(name):
            return False
        for member in self.members_of(name):
            if member.stars:
                return True
            kind = self.kind(member.type)
            if kind in ("size", "address", "object") or (kind in ("struct", "union") and self.differs(member.type)):
                return True
        return False

    def is_device_or_host_address(self, name):
        """8 bytes for both. The upper half of an address of the program is what the program left there, as in every driver."""
        return [m.type for m in self.members_of(name)] == ["VkDeviceAddress", "void"]

    def number_of(self, name):
        if name not in self.used:
            self.used.append(name)
        return f"{{{name}}}"

    def length(self, member, members, places):
        first = member.length.split(",")[0]
        if first in ("", "1", "null-terminated"):
            return "One"
        names = [other.name for other in members]
        if first not in names:
            raise ValueError(f"length {member.length} of {member.name}")
        return f"At({places[names.index(first)]})"

    def field(self, member, members, small, large, places):
        """What to do with this member: None if the same bytes are at both places"""
        at = f"{small}, {large}"
        where = f"{member.type} {member.name}"
        kind = "address" if member.type == "void" else self.kind(member.type)
        count = 1
        for one in member.dimensions:
            count *= one
        if member.stars == 0:
            if kind == "number":
                return None
            if kind == "address":
                return "" if member.type.startswith("PFN_") else f"Address({at})"
            if kind == "size":
                return f"Size({at})" if count == 1 else f"Sizes({at}, {count})"
            if kind == "object":
                return f"Object({at}, {count})"
            if not self.differs(member.type):
                return None
            if kind == "union":
                return self.choice(member, members, small, large, places)
            return f"Inner({at}, {self.number_of(member.type)}, {count})"
        if count != 1:
            raise ValueError(f"list of addresses: {where}")
        structure = kind in ("struct", "union") and self.differs(member.type)
        if kind == "union" and structure:
            raise ValueError(f"address of a union: {where}")
        if member.stars == 1:
            if kind == "object":
                return f"Objects({at}, {self.length(member, members, places)})"
            if structure:
                return f"Structures({at}, {self.number_of(member.type)}, {self.length(member, members, places)})"
            if kind == "size":
                return f"SizeOut({at})"
            return f"Address({at})"
        if member.stars == 2:
            which = f"Some({self.number_of(member.type)})" if structure else "None"
            return f"Addresses({at}, {which}, {self.length(member, members, places)})"
        raise ValueError(where)

    def choice(self, member, members, small, large, places):
        names = [other.name for other in members]
        if not member.selector:
            raise ValueError(f"union without a selector: {member.type} {member.name}")
        cases = []
        for one in self.members_of(member.type):
            field = self.field(one, members, small, large, places)
            if field is None:
                bytes_, _ = self.of_member(one, 4)
                field = f"Same({small}, {large}, {bytes_})"
            cases += [f"({self.registry.values[value]}, {field})" for value in one.selection.split(",")]
        return f"Choice({places[names.index(member.selector)]}, &[{', '.join(cases)}])"

    def structure(self, name):
        members = self.members_of(name)
        small_size, _, small = self.of(name, 4)
        large_size, _, large = self.of(name, 8)
        fields, same = [], None
        first = 0
        stype = "0"
        if members and members[0].name == "sType":
            stype = str(self.registry.values[members[0].stype]) if members[0].stype else "0"
            first = 2  # and pNext
        for member, a, b in list(zip(members, small, large))[first:]:
            field = self.field(member, members, a, b, small)
            if field is None:
                size, _ = self.of_member(member, 4)
                size = 4 if member.bits else size
                if same and same[0] + same[2] == a and same[1] + same[2] == b:
                    same[2] += size
                elif same and a - same[0] == b - same[1]:
                    same[2] = a - same[0] + size  # with a gap that both have
                else:
                    same = [a, b, size]
                    fields.append(same)
            else:
                same = None
                if field:
                    fields.append(field)
        text = ", ".join(f if isinstance(f, str) else "Same({}, {}, {})".format(*f) for f in fields)
        return stype, small_size, large_size, bool(first), text

    def argument(self, member, members):
        """What to do with this argument of a function"""
        names = [other.name for other in members]
        kind = "address" if member.type == "void" else self.kind(member.type)
        stars = member.stars + (1 if member.dimensions else 0)

        def length():
            first = member.length.split(",")[0]
            if first in ("", "1", "null-terminated"):
                return "One"
            if "->" in first:
                structure, inner = first.split("->")
                index = names.index(structure)
                inside = self.members_of(members[index].type)
                at = self.of(members[index].type, 4)[2][[m.name for m in inside].index(inner)]
                return f"Member({index}, {at})"
            index = names.index(first)
            return f"{'Through' if members[index].stars else 'Value'}({index})"

        if stars == 0:
            if kind == "number":
                return "Long" if self.number_bytes(member.type) == 8 else "Word"
            if kind == "struct" or kind == "union":
                raise ValueError(f"structure as an argument: {member.name}")
            return {"size": "Word", "address": "Word", "object": "Object"}[kind]
        if member.type == "VkAllocationCallbacks":
            return "Word"
        structure = kind in ("struct", "union") and self.differs(member.type)
        if stars == 1:
            if kind == "object":
                return f"Objects({length()})" if member.constant else f"NewObjects({length()})"
            if kind == "size":
                return "SizeOut"
            if structure:
                return f"{'In' if member.constant else 'InOut'}({self.number_of(member.type)}, {length()})"
            return "Word"
        if stars == 2 and member.constant:
            return f"Addresses({'Some(' + self.number_of(member.type) + ')' if structure else 'None'}, {length()})"
        raise ValueError(f"{member.type} {member.name}")


def main():
    registry = Registry(sys.argv[1])
    layouts = Layouts(registry)
    functions, by_hand = {}, []
    for name in dict.fromkeys(registry.offered_commands):
        command = registry.commands[name]
        while command.get("alias"):
            command = registry.commands[command.get("alias")]
        members = [Member(registry, one) for one in command.findall("param") if for_vulkan(one)]
        result = registry.real(command.find("proto").findtext("type"))
        try:
            arguments = [layouts.argument(member, members) for member in members]
        except ValueError as problem:
            by_hand.append(f"{name}: {problem}")
            continue
        if result in ("VkDeviceAddress", "uint64_t") or arguments:
            functions[name] = arguments
    # What a program can hang behind another structure
    for name in sorted(registry.offered_types):
        element = registry.types.get(name)
        if element is None or element.get("category") != "struct" or element.get("structextends") is None:
            continue
        if layouts.differs(name):
            layouts.number_of(name)
    rows, done = {}, 0
    while done < len(layouts.used):
        name = layouts.used[done]
        done += 1
        rows[name] = layouts.structure(name)
    order = sorted(rows, key=lambda name: (int(rows[name][0]) == 0, int(rows[name][0]), name))
    place = {name: str(index) for index, name in enumerate(order)}

    def with_numbers(text):
        return re.sub(r"\{(\w+)\}", lambda found: place[found.group(1)], text)

    out = [
        "// SPDX-License-Identifier: GPL-2.0-only",
        "//! What differs between Vulkan for 32-bit and for 64-bit programs of Windows. Written by `scripts/vulkan_layouts.py` from the",
        f"//! description of Vulkan 1.4.{registry.version} by Khronos (`vk.xml`, Apache-2.0 or MIT). Do not change it by hand.",
        "",
        "pub use functions::FUNCTIONS;",
        "pub use structures::{STRUCTURES, WITH_KIND};",
        "",
        "/// Extensions that 32-bit programs do not get",
        f"pub const LEFT_OUT: [&str; {len(registry.left_out)}] = [",
        *(f'    "{name}",' for name in sorted(registry.left_out)),
        "];",
        "",
        "mod structures {",
        "use crate::vulkan::program32::{Field, Field::*, Length::*, Structure};",
        "",
        "/// How many of the structures, which are the first, say their kind",
        f"pub const WITH_KIND: usize = {sum(int(rows[name][0]) != 0 for name in order)};",
        "",
        "/// `kind`, the bytes of a 32-bit and of a 64-bit program, whether another structure can follow, the members",
        f"pub static STRUCTURES: [Structure; {len(order)}] = [",
    ]
    for name in order:
        stype, small, large, chained, fields = rows[name]
        out.append(f"    s({stype}, {small}, {large}, {str(chained).lower()}, &[{with_numbers(fields)}]), // {name}")
    out += [
        "];",
        "",
        "const fn s(kind: u32, small: u16, large: u16, chained: bool, fields: &'static [Field]) -> Structure {",
        "    Structure { kind, small, large, chained, fields }",
        "}",
        "}",
        "",
        "mod functions {",
        "use crate::vulkan::program32::{Argument, Argument::*, Count::*};",
        "",
        "/// The arguments of the functions, in the order of their names",
        f"pub static FUNCTIONS: [(&str, &[Argument]); {len(functions)}] = [",
        *(f'    ("{name}", &[{with_numbers(", ".join(functions[name]))}]),' for name in sorted(functions)),
        "];",
        "}",
        "",
    ]
    with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as file:
        file.write("\n".join(out))
    print(f"{len(order)} structures, {len(functions)} functions; by hand:", *by_hand, sep="\n  ")


if __name__ == "__main__":
    main()
