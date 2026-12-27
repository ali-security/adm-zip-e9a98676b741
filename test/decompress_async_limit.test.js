"use strict";

const { expect } = require("chai");
const fs = require("fs");
const os = require("os");
const path = require("path");
const zlib = require("zlib");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");
const Utils = require("../util");

// Regression tests for GHSA-c6fg-446q-cg94:
// the synchronous getData() path caps inflation at the entry's declared
// uncompressed size (zlib maxOutputLength), but getDataAsync() streamed the
// whole deflate payload into memory and returned it. An archive whose headers
// declare a tiny size could therefore smuggle an arbitrarily large inflated
// buffer past any size check performed on entry.header.size.

const nodeMajor = +process.versions.node.split(".")[0];
// zlib only honours maxOutputLength for the sync API from Node 15 onwards.
const syncCapSupported = nodeMajor >= 15;

const u16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(n >>> 0);
    return b;
};
const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0);
    return b;
};

// Build a single-entry DEFLATED zip. The local and central headers declare
// `declaredSize` uncompressed bytes and carry the real CRC of `payload`, so the
// only lie in the archive is the size field. `content` overrides the compressed
// stream (used for corrupt-stream cases).
function craftDeflated(payload, declaredSize, content) {
    const name = Buffer.from("bomb.bin");
    const compressed = content || zlib.deflateRawSync(payload);
    const crc = Utils.crc32(payload);
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
        u16(8),
        u16(0),
        u16(0),
        u32(crc),
        u32(compressed.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        name,
        compressed
    ]);
    const cd = Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(0),
        u16(8),
        u16(0),
        u16(0),
        u32(crc),
        u32(compressed.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(0),
        name
    ]);
    const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(cd.length), u32(lfh.length), u16(0)]);
    return Buffer.concat([lfh, cd, eocd]);
}

describe("getDataAsync output size limit - GHSA-c6fg-446q-cg94", () => {
    // 4 MiB of highly compressible data: a few KiB on disk once deflated.
    const BOMB = Buffer.alloc(4 * 1024 * 1024, 0x41);

    it("getDataAsync() fails instead of inflating past the declared size", (done) => {
        const zip = new Zip(craftDeflated(BOMB, 1));
        const entry = zip.getEntries()[0];
        expect(entry.header.size).to.equal(1);
        entry.getDataAsync((data, err) => {
            try {
                expect(err, "an over-size entry must be reported as an error").to.be.an("error");
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                expect(data.length, "no inflated data beyond the declared size may be returned").to.be.at.most(1);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("getData() and getDataAsync() both reject the same lying entry", (done) => {
        const zip = new Zip(craftDeflated(BOMB, 1024));
        const entry = zip.getEntries()[0];
        if (syncCapSupported) {
            expect(() => entry.getData()).to.throw();
        }
        entry.getDataAsync((data, err) => {
            try {
                expect(err).to.be.an("error");
                expect(data.length).to.be.at.most(1024);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("a declared size of 0 does not disable the cap", (done) => {
        const zip = new Zip(craftDeflated(BOMB, 0));
        const entry = zip.getEntries()[0];
        expect(entry.header.size).to.equal(0);
        if (syncCapSupported) {
            expect(() => entry.getData(), "sync path must keep a 1-byte floor").to.throw();
        }
        entry.getDataAsync((data, err) => {
            try {
                expect(err, "async path must keep a 1-byte floor").to.be.an("error");
                expect(err.message).to.match(/exceeds the declared uncompressed size/);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("readFileAsync() surfaces the error to the caller", (done) => {
        const zip = new Zip(craftDeflated(BOMB, 1));
        zip.readFileAsync("bomb.bin", (data, err) => {
            try {
                expect(err).to.be.an("error");
                expect(data.length).to.be.at.most(1);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("extractAllToAsync() fails and does not write the oversized entry", (done) => {
        const target = fs.mkdtempSync(path.join(os.tmpdir(), "adm-zip-ghsa-c6fg-"));
        const zip = new Zip(craftDeflated(BOMB, 1));
        zip.extractAllToAsync(target, true, false, (err) => {
            try {
                expect(err).to.be.an("error");
                expect(fs.existsSync(path.join(target, "bomb.bin"))).to.equal(false);
                done();
            } catch (e) {
                done(e);
            } finally {
                rimraf.sync(target);
            }
        });
    });

    it("getDataAsync() reports a corrupt deflate stream through the callback", (done) => {
        // 0xff: final block with reserved block type 3 -> Z_DATA_ERROR from zlib.
        const zip = new Zip(craftDeflated(Buffer.alloc(16), 16, Buffer.from([0xff, 0xff, 0xff, 0xff])));
        zip.getEntries()[0].getDataAsync((data, err) => {
            try {
                expect(err).to.be.an("error");
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("getDataAsync() still inflates an entry whose size matches its header", (done) => {
        const zip = new Zip(craftDeflated(BOMB, BOMB.length));
        zip.getEntries()[0].getDataAsync((data, err) => {
            try {
                expect(err).to.equal(undefined);
                expect(data.length).to.equal(BOMB.length);
                expect(data.equals(BOMB)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("a genuinely empty DEFLATED entry still inflates to an empty buffer", (done) => {
        const empty = Buffer.alloc(0);
        const zip = new Zip(craftDeflated(empty, 0));
        const entry = zip.getEntries()[0];
        expect(entry.getData().length).to.equal(0);
        entry.getDataAsync((data, err) => {
            try {
                expect(err).to.equal(undefined);
                expect(data.length).to.equal(0);
                done();
            } catch (e) {
                done(e);
            }
        });
    });

    it("round-trips a legitimate archive through getDataAsync()", (done) => {
        const payload = Buffer.from("hello world ".repeat(5000));
        const src = new Zip();
        src.addFile("d.txt", payload);
        const zip = new Zip(src.toBuffer());
        zip.readFileAsync("d.txt", (data, err) => {
            try {
                expect(err).to.equal(undefined);
                expect(data.equals(payload)).to.equal(true);
                done();
            } catch (e) {
                done(e);
            }
        });
    });
});
