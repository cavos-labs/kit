import { bytes, plain } from "./plain";

describe("plain", () => {
  it("copies plain values", () => {
    const value = { a: [1, 2n, "x", null, undefined, true], b: new Uint8Array([1]), c: { d: "e" } };
    const copy = plain(value);
    expect(copy).toEqual(value);
    expect(copy.b).not.toBe(value.b);
  });

  it.each([
    ["a boxed string", new String("x")],
    ["another typed array", new Uint16Array(1)],
    ["a date", new Date()],
    ["a map", new Map()],
    ["a function", () => 1],
    ["a prototype", JSON.parse('{"__proto__": {"a": 1}}')],
  ])("refuses %s, however deep", (_name, value) => {
    expect(() => plain({ deep: [value] })).toThrow("malformed");
  });

  it("takes only bytes to sign", () => {
    expect(bytes(Buffer.from([1]))).toHaveLength(1);
    expect(() => bytes([1])).toThrow("malformed");
  });
});
