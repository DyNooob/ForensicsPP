/**
 * Forensics++ (ForensicsPP.com)
 * Local-first browser forensics workbench
 *
 * Copyright (c) 2026 DyNooob. All rights reserved.
 * Author: DyNooob
 * Website: https://www.forensicspp.com
 * Platform: DigiForensics.cn
 * Project: https://github.com/DyNooob/ForensicsPP
 *
 * Forensics++ is an open-source, browser-side toolkit for CTF/MISC,
 * lightweight forensic triage, encoding/decoding, metadata inspection,
 * hashes, archive parsing, and local analysis.
 *
 * Do not use this project for unauthorized access, intrusion,
 * privacy infringement, or unlawful activity.
 *
 * Released under the MIT License.
 * Full source code: https://github.com/DyNooob/ForensicsPP
 */

import type { EvidenceReader } from "../../core/evidence/reader";
import { crc32 } from "../../utils/binary";
import { formatBytes } from "../../utils/files";
import { readFatRoot, type DiskFileEntry, type FatRootCoverage } from "./fatDirectory";

export type { DiskFileEntry } from "./fatDirectory";

export type DiskPartition = {
  index: number;
  scheme: "MBR" | "GPT" | "whole-disk";
  type: string;
  typeCode: string;
  name: string;
  bootable: boolean;
  startLba: number;
  sectors: number;
  startOffset: number;
  size: number;
  filesystem: string;
  rows: Array<[string, string]>;
  entries: DiskFileEntry[];
  fatRoot?: FatRootCoverage;
};

export type DiskAnalysis = {
  name: string;
  size: number;
  sectorSize: number;
  scheme: string;
  rows: Array<[string, string]>;
  partitions: DiskPartition[];
  warnings: string[];
};

export function diskWarningLevel(warning:string):"danger"|"warn" {
  return /^(?:Partition \d+ (?:starts|extends)|Extended partition \d+ has|Logical partition in EBR|FAT partition \d+|Primary GPT|Backup GPT|GPT partition entry \d+ has|GPT protective MBR|Primary and backup GPT|Protective MBR found|Validated backup GPT)/.test(warning) ? "danger" : "warn";
}

function view(bytes: Uint8Array) { return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength); }
function ascii(bytes: Uint8Array, offset: number, length: number) { return offset >= 0 && offset + length <= bytes.length ? new TextDecoder("windows-1252").decode(bytes.subarray(offset, offset + length)).replace(/\0/g, "").trim() : ""; }
function fatVariant(bytes: Uint8Array) {
  if (ascii(bytes, 82, 5) === "FAT32") return "FAT32";
  const label = ascii(bytes, 54, 5);
  return label === "FAT12" || label === "FAT16" ? label : undefined;
}

function hasStandaloneFatBootCode(bytes: Uint8Array, boot: DataView) {
  const jump = bytes[0] === 0xe9 || (bytes[0] === 0xeb && bytes[2] === 0x90);
  return jump && Boolean(fatVariant(bytes)) && [512, 1024, 2048, 4096].includes(boot.getUint16(11, true)) &&
    boot.getUint16(14, true) > 0 && (boot.getUint16(19, true) || boot.getUint32(32, true)) > 0;
}
function utf16le(bytes: Uint8Array, offset: number, length: number) { return offset >= 0 && offset + length <= bytes.length ? new TextDecoder("utf-16le").decode(bytes.subarray(offset, offset + length)).replace(/\0+$/g, "").trim() : ""; }
function safeBig(value: bigint) { return value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : null; }
function guid(bytes: Uint8Array, offset: number) {
  if (offset + 16 > bytes.length) return "";
  const v=view(bytes), a=v.getUint32(offset,true).toString(16).padStart(8,"0"), b=v.getUint16(offset+4,true).toString(16).padStart(4,"0"), c=v.getUint16(offset+6,true).toString(16).padStart(4,"0");
  const tail=Array.from(bytes.subarray(offset+8,offset+16),x=>x.toString(16).padStart(2,"0"));
  return `${a}-${b}-${c}-${tail.slice(0,2).join("")}-${tail.slice(2).join("")}`.toUpperCase();
}
function isZeroGuid(bytes: Uint8Array, offset: number) { for(let i=0;i<16;i++) if(bytes[offset+i]) return false; return true; }

const MBR_TYPES: Record<number,string> = { 0x01:"FAT12",0x04:"FAT16 <32M",0x05:"Extended",0x06:"FAT16",0x07:"NTFS/exFAT/HPFS",0x0b:"FAT32",0x0c:"FAT32 LBA",0x0e:"FAT16 LBA",0x0f:"Extended LBA",0x82:"Linux swap",0x83:"Linux filesystem",0x85:"Linux extended",0x8e:"Linux LVM",0xa5:"FreeBSD",0xab:"Apple boot",0xaf:"Apple HFS/HFS+",0xee:"GPT protective",0xef:"EFI System" };
const EXTENDED_MBR_TYPES = new Set([0x05, 0x0f, 0x85]);
const MAX_EBR_LINKS = 256;
const GPT_TYPES: Record<string,string> = {
  "C12A7328-F81F-11D2-BA4B-00A0C93EC93B":"EFI System",
  "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7":"Microsoft Basic Data",
  "E3C9E316-0B5C-4DB8-817D-F92DF00215AE":"Microsoft Reserved",
  "0FC63DAF-8483-4772-8E79-3D69D8477DE4":"Linux filesystem",
  "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F":"Linux swap",
  "CA7D7CCB-63ED-4C53-861C-1742536059CC":"Linux LUKS",
  "48465300-0000-11AA-AA11-00306543ECAC":"Apple HFS/HFS+",
  "7C3457EF-0000-11AA-AA11-00306543ECAC":"Apple APFS"
};


async function readPartitionBytes(reader:EvidenceReader,partition:DiskPartition,offset:number,length:number,signal?:AbortSignal) {
  if(!Number.isSafeInteger(offset)||offset<0||offset>=partition.size)return new Uint8Array();
  const absolute=partition.startOffset+offset;
  if(!Number.isSafeInteger(absolute)||absolute>=reader.size)return new Uint8Array();
  const available=Math.min(length,partition.size-offset,reader.size-absolute);
  return available>0 ? reader.read(absolute,available,{signal}) : new Uint8Array();
}

async function probeFilesystem(reader: EvidenceReader, partition: DiskPartition, warnings: string[], signal?: AbortSignal) {
  const firstSize=Math.min(partition.size, 2048);
  if(firstSize<=0) return partition;
  const bytes=await reader.read(partition.startOffset, firstSize, {signal}); const v=view(bytes); const rows:Array<[string,string]>=[]; let filesystem="Unknown"; partition.entries=[];
  const fat = bytes.length >= 90 ? fatVariant(bytes) : undefined;
  if(bytes.length>=512 && ascii(bytes,3,8)==="NTFS") {
    filesystem="NTFS"; const bps=v.getUint16(11,true), spc=bytes[13], total=safeBig(v.getBigUint64(40,true)), mft=safeBig(v.getBigUint64(48,true)), mirror=safeBig(v.getBigUint64(56,true));
    rows.push(["Bytes/sector",String(bps)],["Sectors/cluster",String(spc)],["Cluster size",bps&&spc?formatBytes(bps*spc):"--"],["Total sectors",total==null?"--":String(total)],["$MFT LCN",mft==null?"--":String(mft)],["$MFTMirr LCN",mirror==null?"--":String(mirror)],["Volume serial",Array.from(bytes.subarray(72,80),b=>b.toString(16).padStart(2,"0")).reverse().join("").toUpperCase()]);
  } else if(bytes.length>=512 && ascii(bytes,3,8)==="EXFAT") {
    filesystem="exFAT"; const sectorShift=bytes[108], clusterShift=bytes[109], serial=v.getUint32(100,true); rows.push(["Bytes/sector",String(1<<sectorShift)],["Sectors/cluster",String(1<<clusterShift)],["Cluster heap offset",String(v.getUint32(88,true))],["Cluster count",String(v.getUint32(92,true))],["Root directory cluster",String(v.getUint32(96,true))],["Volume serial",serial.toString(16).padStart(8,"0").toUpperCase()]);
  } else if (fat) {
    const fat32 = fat === "FAT32";
    filesystem = fat;
    const root = await readFatRoot(v, fat32, partition, (offset, length) =>
      readPartitionBytes(reader, partition, offset, length, signal), signal);
    partition.entries = root.entries;
    partition.fatRoot = root.coverage;
    if (root.warning) warnings.push(`FAT partition ${partition.index} ${root.warning}`);
    rows.push(
      ["Bytes/sector", String(v.getUint16(11, true))],
      ["Sectors/cluster", String(bytes[13])],
      ["Reserved sectors", String(v.getUint16(14, true))],
      ["FAT copies", String(bytes[16])],
      ["Volume label", ascii(bytes, fat32 ? 71 : 43, 11) || "--"],
      ["Filesystem label", ascii(bytes, fat32 ? 82 : 54, 8) || "--"],
    );
    if (fat32) rows.push(["Root cluster", String(v.getUint32(44, true) & 0x0fffffff)]);
    rows.push(["Root directory entries", String(partition.entries.length)]);
  } else if(bytes.length>=2048 && v.getUint16(1024+56,true)===0xef53) {
    filesystem="EXT2/3/4"; const logBlock=v.getUint32(1024+24,true),blockSize=1024*(2**logBlock),features=v.getUint32(1024+96,true); rows.push(["Inodes",String(v.getUint32(1024,true))],["Blocks",String(v.getUint32(1024+4,true))],["Block size",formatBytes(blockSize)],["Volume name",ascii(bytes,1024+120,16)||"--"],["UUID",guidExt(bytes,1024+104)],["Incompat features",`0x${features.toString(16).toUpperCase()}`]);
  } else if(partition.size>=0x9000) {
    const iso=await readPartitionBytes(reader,partition,0x8000,0x1000,signal);
    if(iso.length>=0x82&&ascii(iso,1,5)==="CD001"){
      const isoView=view(iso);
      filesystem="ISO9660";
      rows.push(["Volume identifier",ascii(iso,0x28,32)||"--"],["Volume space blocks",String(isoView.getUint32(0x50,true))],["Logical block size",String(isoView.getUint16(0x80,true))]);
    }
  }
  partition.filesystem=filesystem; partition.rows=rows; return partition;
}
function guidExt(bytes:Uint8Array,offset:number){return Array.from(bytes.subarray(offset,offset+16),b=>b.toString(16).padStart(2,"0")).join("").toUpperCase();}

function mbrPartition(index:number,type:number,startLba:number,sectors:number,bootable=false):DiskPartition {
  return {index,scheme:"MBR",type:MBR_TYPES[type]??"MBR partition",typeCode:`0x${type.toString(16).padStart(2,"0").toUpperCase()}`,name:"",bootable,startLba,sectors,startOffset:startLba*512,size:sectors*512,filesystem:"Unknown",rows:[],entries:[]};
}

function isExtendedMbrPartition(partition:DiskPartition) {
  return partition.scheme==="MBR" && (partition.typeCode==="0x05" || partition.typeCode==="0x0F" || partition.typeCode==="0x85");
}

async function parseExtendedMbr(reader:EvidenceReader,container:DiskPartition,nextIndex:number,warnings:string[],signal?:AbortSignal) {
  const partitions:DiskPartition[]=[];
  const firstLba=container.startLba;
  const endLba=firstLba+container.sectors;
  const visited=new Set<number>();
  if(firstLba===0) {
    warnings.push(`Extended partition ${container.index} has an invalid EBR at LBA 0.`);
    return partitions;
  }
  let ebrLba=firstLba;
  for(let link=0;link<MAX_EBR_LINKS;link++) {
    if(ebrLba<firstLba||ebrLba>=endLba||ebrLba*512+512>reader.size) {
      warnings.push(`Extended partition ${container.index} has an EBR outside its bounds at LBA ${ebrLba}.`);
      break;
    }
    if(visited.has(ebrLba)) {
      warnings.push(`Extended partition ${container.index} has a cyclic EBR link at LBA ${ebrLba}.`);
      break;
    }
    visited.add(ebrLba);
    const ebr=await reader.read(ebrLba*512,512,{signal});
    if(ebr.length<512||ebr[510]!==0x55||ebr[511]!==0xaa) {
      warnings.push(`Extended partition ${container.index} has an invalid EBR at LBA ${ebrLba}.`);
      break;
    }
    const ev=view(ebr);
    let nextEbr:number|null=null;
    for(let slot=0;slot<4;slot++) {
      const offset=446+slot*16;
      const type=ebr[offset+4],relative=ev.getUint32(offset+8,true),sectors=ev.getUint32(offset+12,true);
      if(!type||!sectors)continue;
      if(EXTENDED_MBR_TYPES.has(type)) {
        if(nextEbr===null)nextEbr=firstLba+relative;
        continue;
      }
      const startLba=ebrLba+relative;
      if(!relative||startLba<firstLba||startLba>=endLba||startLba+sectors>endLba||startLba*512>=reader.size) {
        warnings.push(`Logical partition in EBR ${ebrLba} extends outside the extended partition or image.`);
        continue;
      }
      partitions.push(mbrPartition(nextIndex++,type,startLba,sectors,ebr[offset]===0x80));
    }
    if(nextEbr===null)return partitions;
    ebrLba=nextEbr;
  }
  if(visited.size===MAX_EBR_LINKS)warnings.push(`Extended partition ${container.index} reached the ${MAX_EBR_LINKS}-link EBR limit.`);
  return partitions;
}

type GptTable = {
  partitions:DiskPartition[];
  rows:Array<[string,string]>;
  warnings:string[];
  diskGuid:string;
  arrayCrc:number;
  layoutKey:string;
  alternateLba:number|null;
};
type GptInspection = {status:"absent"} | {status:"invalid";reason:string} | {status:"valid";table:GptTable};
const MAX_GPT_ENTRY_BYTES=16*1024*1024;
const MAX_GPT_ENTRIES=4096;

async function inspectGpt(reader:EvidenceReader,sectorSize:number,headerLba:number,source:"Primary"|"Backup",signal?:AbortSignal):Promise<GptInspection> {
  const totalSectors=Math.floor(reader.size/sectorSize);
  if(headerLba<1||headerLba>=totalSectors)return {status:"absent"};
  const header=await reader.read(headerLba*sectorSize,sectorSize,{signal});
  if(ascii(header,0,8)!=="EFI PART")return {status:"absent"};
  const v=view(header),headerSize=v.getUint32(12,true);
  if(headerSize<92||headerSize>sectorSize)return {status:"invalid",reason:"header size is outside the sector"};
  const headerCopy=Uint8Array.from(header.subarray(0,headerSize));
  headerCopy.fill(0,16,20);
  if(crc32(headerCopy)!==v.getUint32(16,true))return {status:"invalid",reason:"header CRC32 mismatch"};
  const myLba=safeBig(v.getBigUint64(24,true));
  if(myLba!==headerLba)return {status:"invalid",reason:"MyLBA does not match the header location"};
  const firstUsable=safeBig(v.getBigUint64(40,true)),lastUsable=safeBig(v.getBigUint64(48,true));
  const entryLba=safeBig(v.getBigUint64(72,true)),entryCount=v.getUint32(80,true),entrySize=v.getUint32(84,true);
  if(firstUsable==null||lastUsable==null||firstUsable>lastUsable)return {status:"invalid",reason:"usable LBA range is invalid"};
  if(entryLba==null||!entryCount||entrySize<128||entrySize>4096||entrySize%8)return {status:"invalid",reason:"partition entry geometry is invalid"};
  const arrayLength=entryCount*entrySize;
  if(arrayLength>MAX_GPT_ENTRY_BYTES)return {status:"invalid",reason:"partition entry array exceeds the 16 MiB analysis limit"};
  const arraySectors=Math.ceil(arrayLength/sectorSize);
  const arrayInPlace=source==="Primary"
    ? entryLba>headerLba&&entryLba+arraySectors<=firstUsable
    : entryLba>lastUsable&&entryLba+arraySectors<=headerLba;
  if(!arrayInPlace||entryLba*sectorSize+arrayLength>reader.size)return {status:"invalid",reason:"partition entry array is outside its reserved area"};
  const entries=await reader.read(entryLba*sectorSize,arrayLength,{signal});
  const arrayCrc=crc32(entries);
  if(arrayCrc!==v.getUint32(88,true))return {status:"invalid",reason:"partition entry array CRC32 mismatch"};
  const warnings:string[]=[];
  if(lastUsable>=totalSectors)warnings.push("GPT usable LBA range extends beyond the available image.");
  if(entryCount>MAX_GPT_ENTRIES)warnings.push(`GPT has ${entryCount} partition entries; only the first ${MAX_GPT_ENTRIES} are displayed.`);
  const partitions:DiskPartition[]=[];
  const ev=view(entries);
  for(let i=0;i<Math.min(entryCount,MAX_GPT_ENTRIES);i++){
    const o=i*entrySize;
    if(isZeroGuid(entries,o))continue;
    const first=safeBig(ev.getBigUint64(o+32,true)),last=safeBig(ev.getBigUint64(o+40,true));
    if(first==null||last==null||first<firstUsable||last>lastUsable||last<first){
      warnings.push(`GPT partition entry ${i+1} has an invalid LBA range.`);
      continue;
    }
    const sectors=last-first+1,typeCode=guid(entries,o),name=utf16le(entries,o+56,72);
    partitions.push({index:i+1,scheme:"GPT",type:GPT_TYPES[typeCode]??"GPT partition",typeCode,name,bootable:false,startLba:first,sectors,startOffset:first*sectorSize,size:sectors*sectorSize,filesystem:"Unknown",rows:[],entries:[]});
  }
  const rows:Array<[string,string]>=[
    ["GPT source",source],["GPT revision",`0x${v.getUint32(8,true).toString(16).toUpperCase()}`],
    ["Disk GUID",guid(header,56)],["Partition entries",String(entryCount)],
    ["Partition entry size",String(entrySize)],["GPT header CRC32","Valid"],["GPT partition array CRC32","Valid"]
  ];
  return {status:"valid",table:{partitions,rows,warnings,diskGuid:guid(header,56),arrayCrc,layoutKey:`${firstUsable}:${lastUsable}:${entryCount}:${entrySize}`,alternateLba:safeBig(v.getBigUint64(32,true))}};
}

async function detectGpt(reader:EvidenceReader,hasProtectiveMbr:boolean,hasLegacyMbr:boolean,signal?:AbortSignal) {
  const observed:string[]=[];
  for(const sectorSize of [512,4096]){
    const lastLba=Math.floor(reader.size/sectorSize)-1;
    if(lastLba<2)continue;
    const primary=await inspectGpt(reader,sectorSize,1,"Primary",signal);
    if(primary.status==="absent"&&!hasProtectiveMbr)continue;
    const backup=await inspectGpt(reader,sectorSize,lastLba,"Backup",signal);
    if(primary.status==="valid"){
      const warnings=[...primary.table.warnings];
      if(backup.status==="valid"){
        warnings.push(...backup.table.warnings);
        if(primary.table.diskGuid!==backup.table.diskGuid||primary.table.arrayCrc!==backup.table.arrayCrc||primary.table.layoutKey!==backup.table.layoutKey)warnings.push("Primary and backup GPT tables disagree on disk identity, usable range, or partition entries.");
        if(primary.table.alternateLba!==lastLba||backup.table.alternateLba!==1)warnings.push("Primary and backup GPT alternate-LBA pointers disagree with their locations.");
        primary.table.rows.push(["Backup GPT","Valid"]);
      } else {
        warnings.push(`Backup GPT ${backup.status==="absent"?"header is missing":backup.reason}.`);
        primary.table.rows.push(["Backup GPT",backup.status==="absent"?"Missing":"Invalid"]);
      }
      if(!hasProtectiveMbr)warnings.push("GPT protective MBR is missing or invalid.");
      return {gpt:primary.table,sectorSize,warnings};
    }
    if(backup.status==="valid"&&hasLegacyMbr){
      observed.push("Validated backup GPT was ignored because legacy MBR partitions are present without a protective entry.");
      continue;
    }
    if(backup.status==="valid"){
      const reason=primary.status==="absent"?"header is missing":primary.reason;
      const warnings=[`Primary GPT ${reason}; using the validated backup GPT at LBA ${lastLba}.`,...backup.table.warnings];
      if(backup.table.alternateLba!==1)warnings.push("Backup GPT alternate-LBA pointer does not identify the primary header.");
      backup.table.rows.push(["Primary GPT","Invalid"]);
      return {gpt:backup.table,sectorSize,warnings};
    }
    if(primary.status==="invalid")observed.push(`Primary GPT (${sectorSize}-byte sectors): ${primary.reason}.`);
    if(backup.status==="invalid")observed.push(`Backup GPT (${sectorSize}-byte sectors): ${backup.reason}.`);
  }
  if(hasProtectiveMbr)observed.push("Protective MBR found, but no GPT table could be validated within the analysis limits.");
  return {gpt:null,sectorSize:512,warnings:observed};
}

export async function analyzeDiskImage(
  reader: EvidenceReader, name: string, signal?: AbortSignal, onProgress?: (checked: number, total: number) => void
): Promise<DiskAnalysis> {
  const warnings: string[] = [];
  const head = await reader.read(0, 512, { signal });
  if (head.length < 512) throw new Error("Disk image is smaller than one sector.");
  const hv = view(head);
  const fatBoot = hasStandaloneFatBootCode(head, hv);
  const mbrEntries = head[510] === 0x55 && head[511] === 0xaa
    ? Array.from({ length: 4 }, (_, slot) => {
      const offset = 446 + slot * 16;
      return {
        index: slot + 1,
        status: head[offset],
        type: head[offset + 4],
        start: hv.getUint32(offset + 8, true),
        sectors: hv.getUint32(offset + 12, true),
      };
    }).filter(({ type, status, start, sectors }) => type && sectors &&
      (!fatBoot || ((status === 0 || status === 0x80) && start > 0 && start * 512 < reader.size)))
    : [];
  const hasProtectiveMbr = mbrEntries.some((entry) => entry.type === 0xee);
  const hasLegacyMbr = !hasProtectiveMbr && mbrEntries.length > 0;
  const { gpt, sectorSize, warnings: gptWarnings } = await detectGpt(reader, hasProtectiveMbr, hasLegacyMbr, signal);
  warnings.push(...gptWarnings);
  let partitions:DiskPartition[]=[]; const rows:Array<[string,string]>=[["Image",name],["Size",formatBytes(reader.size)],["Random-access reader","File.slice() / EvidenceReader"],["Sector size",String(sectorSize)]]; let scheme="Unknown / unpartitioned";
  if(gpt){
    scheme="GPT";
    partitions=gpt.partitions;
    rows.push(...gpt.rows);
  } else if(hasLegacyMbr || hasProtectiveMbr){
    scheme="MBR";
    for (const entry of mbrEntries) {
      partitions.push(mbrPartition(entry.index, entry.type, entry.start, entry.sectors, entry.status === 0x80));
    }
    let nextIndex=5;
    for(const partition of partitions.filter(isExtendedMbrPartition)){
      const logical=await parseExtendedMbr(reader,partition,nextIndex,warnings,signal);
      partitions.push(...logical);
      nextIndex+=logical.length;
    }
  }
  if(!partitions.length){partitions=[{index:1,scheme:"whole-disk",type:"Whole image",typeCode:"--",name:name,bootable:false,startLba:0,sectors:Math.floor(reader.size/sectorSize),startOffset:0,size:reader.size,filesystem:"Unknown",rows:[],entries:[]}];}
  onProgress?.(0, partitions.length);
  for (const [index, partition] of partitions.entries()) {
    signal?.throwIfAborted();
    if (partition.startOffset >= reader.size) {
      warnings.push(`Partition ${partition.index} starts beyond image size.`);
    } else {
      if (partition.startOffset + partition.size > reader.size) {
        warnings.push(`Partition ${partition.index} extends beyond image size; filesystem probe is bounded to available bytes.`);
        partition.size = Math.max(0, reader.size - partition.startOffset);
      }
      if (!isExtendedMbrPartition(partition)) await probeFilesystem(reader, partition, warnings, signal);
    }
    onProgress?.(index + 1, partitions.length);
  }
  rows.push(["Partition scheme",scheme],["Partitions",String(partitions.length)]); return {name,size:reader.size,sectorSize,scheme,rows,partitions,warnings};
}
