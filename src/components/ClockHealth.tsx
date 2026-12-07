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

import React from "react";
import { Input, Modal } from "antd";
import { CopyOutlined } from "@ant-design/icons";
import { AButton } from "./ui";
import { currentClockEstimate, probeDfmClock, probeNictClock, probeNmimClock, probeNmisaClock, probeParisClock, probePtbClock, probeSiteClock, probeVslClock, type ClockProbe, type ClockSample } from "../utils/clock";
import { copyText } from "../utils/clipboard";
import type { Lang } from "../models";

const REFRESH_INTERVAL = 10 * 60 * 1_000;
const MAX_SAMPLE_AGE = 12 * 60 * 1_000;
const offlineBuild = (import.meta.env as { VITE_OFFLINE?: boolean }).VITE_OFFLINE;
const readClock = () => ({ wall: Date.now(), tick: performance.now() });
const formatUtc = (value: number) => new Date(value).toISOString().replace(/\.\d{3}Z$/, "Z");

type ReferenceCheck = ClockSample | "checking" | "unavailable";

const clockReferences: readonly {
  id: string;
  name: Record<Lang, string>;
  website: string | Record<Lang, string>;
  ntp?: readonly string[];
  ntpGuide?: string | Record<Lang, string>;
  featured?: boolean;
  quickName?: Record<Lang, string>;
  quickLinkLabel?: Record<Lang, string>;
  liveClock?: boolean;
  scope?: Record<Lang, string>;
  aliases?: readonly string[];
  browserCheck?: { label: Record<Lang, string>; probe: ClockProbe };
}[] = [
  {
    id: "ntsc",
    name: { zh: "中国科学院国家授时中心", en: "National Time Service Center, CAS" },
    website: "https://www.ntsc.ac.cn/#clock",
    ntp: ["ntp.ntsc.ac.cn"],
    ntpGuide: "https://lssf.cas.cn/sszs/gykj/cdbssxt/sssqsm/202503/t20250314_5050288.html",
    scope: { zh: "国家标准时间 UTC(NTSC)，北京时间 UTC+08:00", en: "China’s national time scale UTC(NTSC), Beijing time UTC+08:00" },
    aliases: ["中国时间", "中国时间同步", "中国标准时间", "北斗授时", "China Standard Time", "CAS"],
    featured: true,
    liveClock: true,
    quickName: { zh: "国家授时中心", en: "China NTSC" },
    quickLinkLabel: { zh: "北京时间", en: "Beijing clock" },
  },
  {
    id: "microsoft",
    name: { zh: "微软 Windows 时间服务", en: "Microsoft Windows Time" },
    website: {
      zh: "https://learn.microsoft.com/zh-cn/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings",
      en: "https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings",
    },
    ntp: ["time.windows.com"],
    ntpGuide: {
      zh: "https://support.microsoft.com/zh-cn/windows/experience/personalization/set-time-date-and-time-zone-settings-in-windows",
      en: "https://support.microsoft.com/en-us/windows/experience/personalization/set-time-date-and-time-zone-settings-in-windows",
    },
    scope: { zh: "未加入域的 Windows 默认授时源", en: "Default for Windows devices outside a domain" },
    aliases: ["微软时间同步", "Windows 时间同步", "Windows time synchronization", "W32Time"],
    featured: true,
    quickName: { zh: "微软 Windows", en: "Microsoft Windows" },
    quickLinkLabel: { zh: "系统校时说明", en: "Windows sync guide" },
  },
  {
    id: "nim",
    name: { zh: "中国计量科学研究院", en: "National Institute of Metrology, China" },
    website: "https://www.nim.ac.cn/",
    ntp: ["ntp2.nim.ac.cn", "ntp1.nim.ac.cn"],
    ntpGuide: "https://www.nim.ac.cn/nim_time",
    scope: { zh: "国家时间频率基准 UTC(NIM)，北京时间 UTC+08:00", en: "China’s national time scale UTC(NIM), Beijing time UTC+08:00" },
    aliases: ["中国计量院", "中国时间同步", "NIMTime", "China time synchronization"],
    featured: true,
    liveClock: true,
    quickName: { zh: "中国计量院", en: "China NIM" },
    quickLinkLabel: { zh: "北京时间", en: "Beijing clock" },
  },
  {
    id: "nist",
    name: { zh: "美国国家标准与技术研究院（NIST）", en: "U.S. National Institute of Standards and Technology (NIST)" },
    website: "https://www.time.gov/",
    ntp: ["time.nist.gov"],
    ntpGuide: "https://www.nist.gov/pml/time-and-frequency-division/time-distribution/internet-time-service-its",
    scope: { zh: "美国国家时间基准 UTC(NIST)", en: "U.S. national time scale UTC(NIST)" },
    featured: true,
    liveClock: true,
    quickName: { zh: "美国 NIST", en: "U.S. NIST" },
  },
  {
    id: "cstnet",
    name: { zh: "中国科技网标准时间服务", en: "China Science and Technology Network Time Service" },
    website: "https://cnic.cas.cn/tzgg/202609/t20260914_8282758.html",
    ntp: ["time.cstnet.cn", "time.cstcloud.cn"],
    scope: { zh: "面向中国科学院用户", en: "For Chinese Academy of Sciences users" },
    aliases: ["中科院", "中国时间同步", "中国科技云", "CSTNET", "CSTCloud"],
    featured: true,
    quickName: { zh: "中国科技网", en: "China CSTNET" },
  },
  {
    id: "tuna",
    name: { zh: "清华大学 TUNA 授时", en: "Tsinghua University TUNA Time Service" },
    website: "https://mirrors.tuna.tsinghua.edu.cn/tuna/tunight/2023-03-04-welcome-and-ipsec/slides/PowerTUNA.pdf#page=8",
    ntp: ["ntp.tuna.tsinghua.edu.cn"],
    featured: true,
    quickName: { zh: "清华大学 TUNA", en: "Tsinghua TUNA" },
  },
  {
    id: "cn-pool",
    name: { zh: "NTP Pool 中国区", en: "NTP Pool · China" },
    website: { zh: "https://www.ntppool.org/zh/zone/cn", en: "https://www.ntppool.org/en/zone/cn" },
    ntp: ["0.cn.pool.ntp.org", "1.cn.pool.ntp.org", "2.cn.pool.ntp.org", "3.cn.pool.ntp.org"],
    scope: { zh: "社区运营的公网授时池，地址会轮换", en: "Community-run public pool with rotating servers" },
    aliases: ["cn.pool.ntp.org", "中国公用时间服务器"],
    featured: true,
    quickName: { zh: "NTP Pool 中国区", en: "NTP Pool China" },
  },
  {
    id: "fudan",
    name: { zh: "复旦大学网络时钟服务", en: "Fudan University Network Time Service" },
    website: "https://xxb.fudan.edu.cn/wlszxdfw/list.htm",
    ntp: ["ntp.fudan.edu.cn"],
  },
  {
    id: "ustc",
    name: { zh: "中国科学技术大学授时", en: "University of Science and Technology of China" },
    website: "https://scc.ustc.edu.cn/zlsc/sycjwt2/201801/t20180107_290450.html",
    ntp: ["time.ustc.edu.cn"],
    scope: { zh: "高校网络授时", en: "University network time service" },
    aliases: ["中科大", "USTC"],
    quickName: { zh: "中国科大", en: "USTC" },
  },
  {
    id: "nju",
    name: { zh: "南京大学网络授时", en: "Nanjing University Network Time Service" },
    website: { zh: "https://oi.nju.edu.cn/21411/listm.htm", en: "https://itsc.nju.edu.cn/itsc_en/30105/list.htm" },
    ntp: ["ntp.nju.edu.cn"],
    scope: { zh: "面向校园网用户", en: "For campus network users" },
    aliases: ["南大", "NJU"],
  },
  {
    id: "hust",
    name: { zh: "华中科技大学网络授时", en: "Huazhong University of Science and Technology Time Service" },
    website: "https://imo.hust.edu.cn/wlyjsfw/fwlb/NTPfw.htm",
    ntp: ["ntp.hust.edu.cn"],
    scope: { zh: "面向校园网用户，时钟源来自国家精密重力测量科学中心", en: "For campus network users. Clock source provided by the National Center for Precision Gravity Measurement." },
    aliases: ["华科", "HUST"],
  },
  {
    id: "hko",
    name: { zh: "香港天文台", en: "Hong Kong Observatory" },
    website: { zh: "https://www.hko.gov.hk/sc/gts/time/clock_e.html", en: "https://www.hko.gov.hk/en/gts/time/clock_e.html" },
    ntp: ["stdtime.gov.hk", "time.hko.hk"],
    ntpGuide: { zh: "https://www.hko.gov.hk/sc/nts/ntime.htm", en: "https://www.hko.gov.hk/en/nts/ntime.htm" },
    scope: { zh: "香港标准时间（UTC+08:00）", en: "Hong Kong Standard Time (UTC+08:00)" },
    featured: true,
    liveClock: true,
    quickName: { zh: "香港天文台", en: "Hong Kong HKO" },
  },
  {
    id: "dsmg",
    name: { zh: "澳门地球物理气象局", en: "Macao Meteorological and Geophysical Bureau (DSMG)" },
    website: { zh: "https://www.dsmg.gov.mo/zh-hans/time-service", en: "https://www.dsmg.gov.mo/en/time-service" },
    ntp: ["time.smg.gov.mo"],
    scope: { zh: "澳门标准时间", en: "Macao standard time" },
    aliases: ["Macau"],
    featured: true,
    quickName: { zh: "澳门气象局", en: "Macao DSMG" },
  },
  {
    id: "stdtime",
    name: { zh: "台湾时间与频率标准实验室", en: "Taiwan Time and Frequency Standards Laboratory" },
    website: "https://www.stdtime.gov.tw/home/WebClock",
    ntp: ["time.stdtime.gov.tw", "clock.stdtime.gov.tw"],
    liveClock: true,
  },
  {
    id: "apple",
    name: { zh: "Apple 设备授时", en: "Apple Device Time Service" },
    website: { zh: "https://support.apple.com/zh-cn/101555#device-setup", en: "https://support.apple.com/en-us/101555#device-setup" },
    ntp: ["time.apple.com", "time-macos.apple.com"],
  },
  {
    id: "nmim",
    name: { zh: "马来西亚国家计量院（NMIM）", en: "National Metrology Institute of Malaysia (NMIM)" },
    website: "https://mst.sirim.my/",
    scope: { zh: "马来西亚标准时间（UTC+08:00）", en: "Malaysian Standard Time (UTC+08:00)" },
    aliases: ["马来西亚时间", "MST", "SIRIM"],
    liveClock: true,
    browserCheck: { label: { zh: "马来西亚 NMIM", en: "NMIM · Malaysia" }, probe: probeNmimClock },
  },
  {
    id: "npl",
    name: { zh: "英国国家物理实验室（NPL）", en: "UK National Physical Laboratory (NPL)" },
    website: "https://www.npl.co.uk/products-services/time-frequency/network-time-protocol/user-guide",
    ntp: ["ntp1.npl.co.uk", "ntp2.npl.co.uk", "ntp3.npl.co.uk", "ntp4.npl.co.uk", "ntp5.npl.co.uk"],
    scope: { zh: "英国国家时间基准 UTC(NPL)", en: "UK national time scale UTC(NPL)" },
    featured: true,
    quickName: { zh: "英国 NPL", en: "UK NPL" },
  },
  {
    id: "npli",
    name: { zh: "印度国家物理实验室（CSIR-NPL）", en: "India’s National Physical Laboratory (CSIR-NPL)" },
    website: "https://www.nplindia.in/clockcode/html/",
    ntp: ["time.nplindia.org"],
    scope: { zh: "印度标准时间（UTC+05:30）", en: "Indian Standard Time (UTC+05:30)" },
    aliases: ["UTC(NPLI)", "IST"],
    liveClock: true,
  },
  {
    id: "nict",
    name: { zh: "日本信息通信研究机构（NICT）", en: "Japan’s National Institute of Information and Communications Technology (NICT)" },
    website: "https://www.nict.go.jp/JST/JST5.html",
    ntp: ["ntp.nict.jp"],
    ntpGuide: "https://www.nict.go.jp/en/sts/ntp.html",
    scope: { zh: "日本标准时间（UTC+09:00）", en: "Japan Standard Time (UTC+09:00)" },
    quickName: { zh: "日本 NICT", en: "Japan NICT" },
    liveClock: true,
    browserCheck: { label: { zh: "日本 NICT", en: "NICT · Japan" }, probe: probeNictClock },
  },
  {
    id: "kriss",
    name: { zh: "韩国标准科学研究院（KRISS）", en: "Korea Research Institute of Standards and Science (KRISS)" },
    website: "https://www.kriss.re.kr/board.es?act=view&bid=0002&list_no=63463&mid=a10503000000",
    ntp: ["ntp.kriss.re.kr"],
  },
  {
    id: "nmc",
    name: { zh: "新加坡国家计量中心（NMC）", en: "National Metrology Centre, Singapore (NMC)" },
    website: "https://www.a-star.edu.sg/nmc/Research-and-Development/Labs/FL",
    ntp: ["nets.org.sg"],
    scope: { zh: "新加坡标准时间（UTC+08:00）", en: "Singapore Standard Time (UTC+08:00)" },
  },
  {
    id: "ptb",
    name: { zh: "德国联邦物理技术研究院（PTB）", en: "Germany’s National Metrology Institute (PTB)" },
    website: "https://uhr.ptb.de/",
    ntp: ["ptbtime1.ptb.de", "ptbtime2.ptb.de", "ptbtime3.ptb.de", "ptbtime4.ptb.de"],
    ntpGuide: "https://www.ptb.de/cms/ptb/fachabteilungen/abt9/gruppe-95/ref-952/zeitsynchronisation-von-rechnern-mit-hilfe-des-network-time-protocol-ntp.html",
    scope: { zh: "德国法定时间 UTC(PTB)，支持 NTS", en: "German legal time UTC(PTB), with NTS support" },
    liveClock: true,
    quickName: { zh: "德国 PTB", en: "Germany PTB" },
    browserCheck: { label: { zh: "德国 PTB", en: "PTB · Germany" }, probe: probePtbClock },
  },
  {
    id: "nrc",
    name: { zh: "加拿大国家研究委员会（NRC）", en: "National Research Council Canada (NRC)" },
    website: "https://nrc.canada.ca/en/web-clock/",
    ntp: ["time.nrc.ca", "time.chu.nrc.ca"],
    ntpGuide: "https://www.cnrc.canada.ca/en/certifications-evaluations-standards/canadas-official-time/network-time-protocol-ntp",
    scope: { zh: "加拿大国家时间基准，可查看 UTC 与本机时差", en: "Canada’s national time scale, with a UTC clock and device offset" },
    featured: true,
    liveClock: true,
    quickName: { zh: "加拿大 NRC", en: "Canada NRC" },
  },
  {
    id: "metas",
    name: { zh: "瑞士联邦计量研究院（METAS）", en: "Swiss Federal Institute of Metrology (METAS)" },
    website: "https://www.metas.admin.ch/en/time-dissemination-via-ntp",
    ntp: ["ntp.metas.ch", "ntp11.metas.ch", "ntp12.metas.ch", "ntp13.metas.ch"],
    scope: { zh: "瑞士官方时间，公开一级 NTP 服务", en: "Official Swiss time via public stratum-1 NTP servers" },
    quickName: { zh: "瑞士 METAS", en: "Switzerland METAS" },
  },
  {
    id: "cesnet",
    name: { zh: "捷克科研网络 CESNET", en: "Czech Research and Education Network (CESNET)" },
    website: "https://www.cesnet.cz/en/services/network-1/time-services-31",
    ntp: ["tik.cesnet.cz", "tak.cesnet.cz"],
    scope: { zh: "铯钟溯源 UTC，公开一级 NTP 服务", en: "Public stratum-1 NTP with a cesium clock linked to UTC" },
    quickName: { zh: "捷克 CESNET", en: "Czechia CESNET" },
  },
  {
    id: "orb",
    name: { zh: "比利时皇家天文台（ORB）", en: "Royal Observatory of Belgium (ORB)" },
    website: "https://betime.be/en/services/ntp-intro.php",
    ntp: ["ntp.oma.be"],
    scope: { zh: "公开 NTP 服务，溯源至比利时国家时标 UTC(ORB)", en: "Public NTP service traceable to Belgium’s national time scale UTC(ORB)" },
  },
  {
    id: "inrim",
    name: { zh: "意大利国家计量研究院（INRiM）", en: "Italy’s National Institute of Metrological Research (INRiM)" },
    website: "https://www.inrim.it/en/research/scientific-sectors/time-and-frequency/ntp-network-time-protocol",
    ntp: ["ntp1.inrim.it"],
  },
  {
    id: "netnod",
    name: { zh: "瑞典国家授时（Netnod）", en: "Swedish Distributed Time (Netnod)" },
    website: "https://www.netnod.se/ntp/connect-to-ntp-servers",
    ntp: ["ntp.netnod.se"],
  },
  {
    id: "bev",
    name: { zh: "奥地利联邦计量测绘局（BEV）", en: "Austrian Federal Office of Metrology and Surveying (BEV)" },
    website: "https://www.bev.gv.at/en/Topics/Metrology-Service/Metrological-Subject-Fields/Time-Services/Internet-Time-Synchronization.html",
    ntp: ["bevtime1.metrologie.at", "bevtime2.metrologie.at", "time.metrologie.at"],
    scope: { zh: "奥地利国家时标 UTC(BEV)，支持 NTS", en: "Austrian national time scale UTC(BEV), with NTS support" },
  },
  {
    id: "gum",
    name: { zh: "波兰中央计量局（GUM）", en: "Polish Central Office of Measures (GUM)" },
    website: "https://czas.gum.gov.pl/",
    ntp: ["tempus1.gum.gov.pl", "tempus2.gum.gov.pl"],
    ntpGuide: "https://gum.gov.pl/en/services/time-service/187%2CTime-Service.html",
    scope: { zh: "波兰国家时标 UTC(PL)", en: "Polish national time scale UTC(PL)" },
    liveClock: true,
  },
  {
    id: "ume",
    name: { zh: "土耳其国家计量院（TÜBİTAK UME）", en: "Türkiye’s National Metrology Institute (TÜBİTAK UME)" },
    website: "https://www.ume.tubitak.gov.tr/en/physics-group-laboratories/time-frequency-and-wavelength-laboratory/",
    ntp: ["time.ume.tubitak.gov.tr"],
    scope: { zh: "土耳其国家时标 UTC(UME)，公开 NTP", en: "Türkiye’s national time scale UTC(UME), public NTP" },
    aliases: ["Turkey", "TUBITAK"],
  },
  {
    id: "vsl",
    name: { zh: "荷兰国家计量院（VSL）", en: "Dutch National Metrology Institute (VSL)" },
    website: "https://www.vsl.nl/en/vsl-time/",
    liveClock: true,
    browserCheck: { label: { zh: "荷兰 VSL", en: "VSL · Netherlands" }, probe: probeVslClock },
  },
  {
    id: "dfm",
    name: { zh: "丹麦国家计量院（DFM）", en: "Danish National Metrology Institute (DFM)" },
    website: "https://dfm.dk/en/clock/",
    ntp: ["time.dfm.dk"],
    ntpGuide: "https://dfm.dk/en/ntp/",
    scope: { zh: "丹麦国家时标 UTC(DFM)，支持 NTS", en: "Danish national time scale UTC(DFM), with NTS support" },
    liveClock: true,
    browserCheck: { label: { zh: "丹麦 DFM", en: "DFM · Denmark" }, probe: probeDfmClock },
  },
  {
    id: "mikes",
    name: { zh: "芬兰国家计量院（VTT MIKES）", en: "National Metrology Institute of Finland (VTT MIKES)" },
    website: "https://www.vttresearch.com/en/ourservices/time-finland-ntp-network-time-service",
    ntp: ["time.mikes.fi", "time1.mikes.fi", "time2.mikes.fi"],
    scope: { zh: "芬兰国家时标 UTC(MIKE)", en: "Finnish national time scale UTC(MIKE)" },
    liveClock: true,
  },
  {
    id: "paris",
    name: { zh: "法国巴黎天文台", en: "Paris Observatory" },
    website: "https://heurelegalefrancaise.fr/",
    ntp: ["ntp.obspm.fr"],
    scope: { zh: "法国法定时间，基于 UTC(OP)", en: "French legal time, based on UTC(OP)" },
    liveClock: true,
    browserCheck: { label: { zh: "法国巴黎天文台", en: "Paris Observatory · France" }, probe: probeParisClock },
  },
  {
    id: "msl",
    name: { zh: "新西兰测量标准实验室（MSL）", en: "Measurement Standards Laboratory of New Zealand (MSL)" },
    website: "https://www.measurement.govt.nz/about-us/official-new-zealand-time/about-time",
    ntp: ["pool.msltime.measurement.govt.nz"],
    scope: { zh: "新西兰国家时标 UTC(MSL)，仅限新西兰网络", en: "New Zealand’s national time scale UTC(MSL), available on New Zealand networks" },
  },
  {
    id: "nmi-au",
    name: { zh: "澳大利亚国家计量院（NMI）", en: "Australia’s National Measurement Institute (NMI)" },
    website: "https://www.industry.gov.au/national-measurement-institute/nmi-services/physical-measurement-services/time-and-frequency-services",
    scope: { zh: "澳大利亚法定时间 UTC(AUS)，NTP 服务需注册", en: "Australia’s legal time UTC(AUS). NTP requires registration." },
    aliases: ["Australia", "UTC(AUS)"],
  },
  {
    id: "nmisa",
    name: { zh: "南非国家计量院（NMISA）", en: "National Metrology Institute of South Africa (NMISA)" },
    website: "https://time.nmisa.org/time/",
    scope: { zh: "南非国家时间基准 UTC(ZA)，当地标准时间 UTC+02:00", en: "South Africa’s national time scale UTC(ZA), local standard time UTC+02:00" },
    liveClock: true,
    browserCheck: { label: { zh: "南非 NMISA", en: "NMISA · South Africa" }, probe: probeNmisaClock },
  },
  {
    id: "roa",
    name: { zh: "西班牙皇家海军天文台（ROA）", en: "Spanish Royal Navy Observatory (ROA)" },
    website: "https://armada.defensa.gob.es/ArmadaPortal/page/Portal/ArmadaEspannola/cienciaobservatorio/prefLang-es/06Hora--00Hora",
    ntp: ["hora.roa.es", "minuto.roa.es"],
    scope: { zh: "西班牙法定时间，基于 UTC(ROA)", en: "Spanish legal time, based on UTC(ROA)" },
  },
  {
    id: "ntpbr",
    name: { zh: "巴西国家天文台与 NIC.br", en: "Brazilian National Observatory and NIC.br" },
    website: "https://ntp.br/conteudo/estrutura/",
    ntp: ["a.ntp.br", "b.ntp.br", "c.ntp.br"],
    scope: { zh: "主要服务巴西网络用户", en: "Primarily serves users in Brazil" },
  },
  {
    id: "onrj",
    name: { zh: "巴西国家天文台标准时间", en: "Brazilian National Observatory official time" },
    website: "https://www.gov.br/observatorio/pt-br/assuntos/areas-de-atuacao/tempo-e-frequencia/acerte-seu-computador-via-internet",
    ntp: ["200.20.186.75", "200.20.186.94"],
    scope: { zh: "巴西国家天文台公开 NTP，时标 UTC(ONRJ)", en: "Public NTP from Brazil’s National Observatory, UTC(ONRJ)" },
  },
  {
    id: "bmkg",
    name: { zh: "印度尼西亚气象、气候和地球物理局（BMKG）", en: "Indonesia’s Meteorology, Climatology, and Geophysics Agency (BMKG)" },
    website: "https://ntp.bmkg.go.id/",
    ntp: ["ntp.bmkg.go.id", "time.bmkg.go.id", "jam.bmkg.go.id"],
    ntpGuide: "https://www.bmkg.go.id/tanda-waktu",
    scope: { zh: "印度尼西亚国家授时服务", en: "Indonesia’s national time service" },
    liveClock: true,
  },
  {
    id: "cenam",
    name: { zh: "墨西哥国家计量中心（CENAM）", en: "Mexico’s National Metrology Center (CENAM)" },
    website: "https://www.cenam.mx/hora_oficial/",
    ntp: ["cronos.cenam.mx"],
    ntpGuide: "https://www.cenam.mx/hora_oficial/sincronia.aspx",
    scope: { zh: "墨西哥法定时间，基于 UTC(CNM)", en: "Mexico’s legal time, based on UTC(CNM)" },
    liveClock: true,
  },
  {
    id: "inm-co",
    name: { zh: "哥伦比亚国家计量院（INM）", en: "Colombia’s National Metrology Institute (INM)" },
    website: "https://horalegal.inm.gov.co/",
    ntp: ["ntp1.inm.gov.co", "ntp2.inm.gov.co"],
    scope: { zh: "哥伦比亚法定时间（UTC−05:00）", en: "Colombian legal time (UTC−05:00)" },
    liveClock: true,
  },
  {
    id: "usno",
    name: { zh: "美国海军天文台（USNO）", en: "U.S. Naval Observatory (USNO)" },
    website: "https://www.cnmoc.usff.navy.mil/Our-Commands/United-States-Naval-Observatory/Precise-Time-Department/Network-Time-Protocol-NTP/",
    ntp: ["tick.usno.navy.mil", "tock.usno.navy.mil"],
    scope: { zh: "基于美国海军天文台主时钟 UTC(USNO)", en: "Based on the U.S. Naval Observatory Master Clock UTC(USNO)" },
    quickName: { zh: "美国 USNO", en: "U.S. USNO" },
  },
  {
    id: "nimt",
    name: { zh: "泰国国家计量院（NIMT）", en: "National Institute of Metrology, Thailand (NIMT)" },
    website: "https://www.nimt.or.th/main/?page_id=15520",
    ntp: ["time1.nimt.or.th", "time2.nimt.or.th", "time3.nimt.or.th", "time4.nimt.or.th", "time5.nimt.or.th"],
    scope: { zh: "泰国国家标准时间授时服务", en: "Thailand’s national standard time service" },
    quickName: { zh: "泰国 NIMT", en: "Thailand NIMT" },
  },
  {
    id: "alibaba",
    name: { zh: "阿里云公共授时", en: "Alibaba Cloud Public NTP" },
    website: {
      zh: "https://www.alibabacloud.com/help/zh/ecs/user-guide/alibaba-cloud-ntp-server",
      en: "https://www.alibabacloud.com/help/en/ecs/user-guide/alibaba-cloud-ntp-server",
    },
    ntp: ["ntp.aliyun.com", "ntp1.aliyun.com"],
    scope: { zh: "国内云厂商公网授时", en: "Public NTP from a Chinese cloud provider" },
    quickName: { zh: "阿里云", en: "Alibaba Cloud" },
  },
  {
    id: "tencent",
    name: { zh: "腾讯云公共授时", en: "Tencent Cloud Public NTP" },
    website: {
      zh: "https://cloud.tencent.com/document/product/213/30392",
      en: "https://intl.cloud.tencent.com/document/product/213/32379?lang=en",
    },
    ntp: ["ntp.tencent.com", "ntp1.tencent.com"],
    scope: { zh: "国内云厂商公网授时", en: "Public NTP from a Chinese cloud provider" },
    quickName: { zh: "腾讯云", en: "Tencent Cloud" },
  },
  {
    id: "aws",
    name: { zh: "亚马逊云科技公共授时", en: "Amazon Time Sync Service" },
    website: {
      zh: "https://docs.aws.amazon.com/zh_cn/AWSEC2/latest/UserGuide/configure-time-sync.html",
      en: "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-time-sync.html",
    },
    ntp: ["time.aws.com"],
    aliases: ["AWS", "Amazon Public NTP"],
  },
  {
    id: "cloudflare",
    name: { zh: "Cloudflare 公共授时", en: "Cloudflare Public NTP" },
    website: "https://developers.cloudflare.com/time-services/ntp/usage/",
    ntp: ["time.cloudflare.com"],
  },
  {
    id: "google",
    name: { zh: "Google 公共授时", en: "Google Public NTP" },
    website: "https://developers.google.com/time",
    ntp: ["time.google.com"],
  },
];

const featuredReferences = clockReferences.filter(reference => reference.featured);
const moreReferences = clockReferences.filter(reference => !reference.featured);
const browserReferences = clockReferences.flatMap(({ id, name, website, browserCheck }) =>
  browserCheck ? [{ id, name, website, ...browserCheck }] : []);
const ntpCommandReferences = clockReferences.filter(({ ntp }) => ntp?.length);
const quickNtpReferences = clockReferences.flatMap(reference => {
  const { quickName, ntp } = reference;
  return quickName && ntp?.[0] ? [{ ...reference, quickName, host: ntp[0] }] : [];
});
const primaryReferenceIds = new Set(["ntsc", "microsoft", "nim", "nist", "hko", "nict"]);
const primaryNtpReferences = quickNtpReferences.filter(({ id }) => primaryReferenceIds.has(id));
const otherNtpReferences = quickNtpReferences.filter(({ id }) => !primaryReferenceIds.has(id));

const timeScaleReferences = [
  {
    name: { zh: "国家授时中心《时间频率公报》", en: "NTSC Time and Frequency Bulletin" },
    scope: "UTC(NTSC)",
    url: "https://www.ntsc.ac.cn/xscbw_/sjplgb/202011/t20201120_5759557.html",
  },
  {
    name: { zh: "中国计量院国家时间频率计量基准", en: "China NIM time and frequency standard" },
    scope: "UTC(NIM)",
    url: "https://www.nim.ac.cn/nim_time_description",
  },
  {
    name: { zh: "国家天文科学数据中心时频数据库", en: "National Astronomical Data Center time database" },
    scope: { zh: "可查询时间频率公报与原子钟历史数据", en: "Search time and frequency bulletins and historical atomic clock data" },
    url: "https://nadc.china-vo.org/timedb/",
  },
  {
    name: { zh: "国际计量局 Circular T 月报", en: "BIPM Circular T monthly bulletin" },
    scope: { zh: "UTC 与各国实验室时标的差值", en: "Offsets between UTC and national time scales" },
    url: "https://www.bipm.org/en/time-ftp/circular-t",
  },
  {
    name: { zh: "国际计量局快速协调世界时周报", en: "BIPM Rapid UTC weekly results" },
    scope: { zh: "UTCr 与参与实验室时标的日差值", en: "Daily offsets between UTCr and participating laboratories’ time scales" },
    url: "https://www.bipm.org/en/time-ftp/utcr",
  },
  {
    name: { zh: "澳大利亚国家计量院时频数据", en: "Australian NMI time and frequency data" },
    scope: "UTC(AUS)",
    url: "https://timedata.nmi.gov.au/",
  },
] as const;

const localizeWebsite = (website: string | Record<Lang, string>, lang: Lang) => typeof website === "string" ? website : website[lang];

function searchClockReferences(query: string) {
  const terms = query.normalize("NFKC").toLowerCase().trim().split(/\s+/);
  return clockReferences.filter(({ id, name, ntp, scope, aliases }) => {
    const searchable = [id, ...Object.values(name), ...(ntp ?? []), ...Object.values(scope ?? {}), ...(aliases ?? [])]
      .join(" ").normalize("NFKC").toLowerCase();
    return terms.every(term => searchable.includes(term));
  });
}

function NtpOffsetCommands({ id, lang, host, onHostChange, detailsRef, sourceRef }: {
  id: string;
  lang: Lang;
  host: string;
  onHostChange: (host: string) => void;
  detailsRef: React.Ref<HTMLDetailsElement>;
  sourceRef: React.Ref<HTMLSelectElement>;
}) {
  const zh = lang === "zh";
  const [platform, setPlatform] = React.useState("windows");
  const [copied, setCopied] = React.useState<{ command: string; ok: boolean } | null>(null);
  const commands: Record<string, string> = {
    windows: `w32tm /stripchart /computer:${host} /dataonly /samples:3`,
    macos: `sntp -t 3 ${host}`,
    linux: `ntpdate -q ${host}`,
  };
  const command = commands[platform];

  const copy = async () => setCopied({ command, ok: await copyText(command, { feedback: false }) });

  return <details id={id} className="clock-ntp-commands" ref={detailsRef}>
    <summary>{zh ? "用系统查询 NTP 时差" : "Check NTP offset in a terminal"}</summary>
    <p className="clock-details-note">{zh
      ? "浏览器无法直接查询 NTP。复制只读命令到终端运行，查询本机与所选授时源的时差。"
      : "Use your terminal for NTP queries. The read-only command measures the offset between the selected source and your computer."}</p>
    <div className="clock-ntp-command-fields">
      <label><span>{zh ? "授时源" : "Time source"}</span>
        <select ref={sourceRef} value={host} onChange={event => onHostChange(event.target.value)}>
          {ntpCommandReferences.map(reference => <optgroup key={reference.id} label={reference.name[lang]}>
            {reference.ntp?.map(address => <option key={address} value={address}>{address}</option>)}
          </optgroup>)}
        </select>
      </label>
      <label><span>{zh ? "系统" : "Operating system"}</span>
        <select value={platform} onChange={event => setPlatform(event.target.value)}>
          <option value="windows">Windows</option>
          <option value="macos">macOS</option>
          <option value="linux">Linux</option>
        </select>
      </label>
    </div>
    {platform === "linux" && <p className="clock-details-note">{zh ? "需要系统已安装 ntpdate。" : "Requires ntpdate on your system."}</p>}
    <div className="clock-ntp-command-value">
      <code>{command}</code>
      <AButton variant="text" onClick={() => void copy()}>{zh ? "复制命令" : "Copy command"}</AButton>
    </div>
    <div className="clock-details-note clock-copy-status" role="status">{copied?.command === command && (copied.ok
      ? (zh ? "已复制命令" : "Command copied")
      : (zh ? "请选中命令手动复制" : "Select the command to copy it manually"))}</div>
  </details>;
}

export function ClockHealth({ lang }: { lang: Lang }) {
  const zh = lang === "zh";
  const locale = zh ? "zh-CN" : "en-GB";
  const siteClockAllowed = !offlineBuild && /^https?:$/.test(window.location.protocol);
  const [now, setNow] = React.useState(readClock);
  const [sample, setSample] = React.useState<ClockSample | null>(null);
  const [checking, setChecking] = React.useState(false);
  const [open, setOpen] = React.useState(false);
  const [copyFailed, setCopyFailed] = React.useState(false);
  const [ntpCopy, setNtpCopy] = React.useState<{ host: string; copied: boolean; shortcut: boolean } | null>(null);
  const [ntpHost, setNtpHost] = React.useState("time.windows.com");
  const ntpCommands = React.useRef<HTMLDetailsElement>(null);
  const ntpCommandsId = React.useId();
  const ntpCommandSource = React.useRef<HTMLSelectElement>(null);
  const [sourceQuery, setSourceQuery] = React.useState("");
  const referencesTitle = React.useId();
  const referencesHeading = React.useRef<HTMLHeadingElement>(null);
  const comparisonTitle = React.useId();
  const comparisonPanel = React.useRef<HTMLDetailsElement>(null);
  const comparisonHeading = React.useRef<HTMLHeadingElement>(null);
  const request = React.useRef<AbortController | null>(null);
  const referenceRequests = React.useRef(new Map<string, AbortController>()).current;
  const [referenceChecks, setReferenceChecks] = React.useState<Record<string, ReferenceCheck>>({});
  const lastAttempt = React.useRef(-Infinity);

  const check = React.useCallback(async () => {
    if (!siteClockAllowed || !navigator.onLine || request.current) return;
    const controller = new AbortController();
    request.current = controller;
    lastAttempt.current = performance.now();
    setChecking(true);
    try {
      const target = new URL(`${import.meta.env.BASE_URL}clock-probe.json`, window.location.href);
      const next = await probeSiteClock(target, controller.signal);
      if (!controller.signal.aborted) {
        setNow(readClock());
        setSample(next);
      }
    } catch {
      if (!controller.signal.aborted) setSample(null);
    } finally {
      if (request.current === controller) {
        request.current = null;
        setChecking(false);
      }
    }
  }, [siteClockAllowed]);

  const checkReference = async (id: string, probe: ClockProbe) => {
    if (!siteClockAllowed || referenceRequests.has(id)) return;
    const update = (result: ReferenceCheck) => setReferenceChecks(current => ({ ...current, [id]: result }));
    if (!navigator.onLine) {
      update("unavailable");
      return;
    }
    const controller = new AbortController();
    referenceRequests.set(id, controller);
    update("checking");
    try {
      const result = await probe(controller.signal);
      if (!controller.signal.aborted) {
        setNow(readClock());
        update(result);
      }
    } catch {
      if (!controller.signal.aborted) update("unavailable");
    } finally {
      if (referenceRequests.get(id) === controller) referenceRequests.delete(id);
    }
  };

  const abortReferenceChecks = React.useCallback(() => {
    const interrupted = Array.from(referenceRequests.keys());
    for (const controller of referenceRequests.values()) controller.abort();
    referenceRequests.clear();
    return interrupted;
  }, [referenceRequests]);

  const close = () => {
    const interrupted = abortReferenceChecks();
    if (interrupted.length) setReferenceChecks(current => {
      const next = { ...current };
      for (const id of interrupted) delete next[id];
      return next;
    });
    setSourceQuery("");
    setNtpHost("time.windows.com");
    setOpen(false);
  };

  React.useEffect(() => {
    const row = document.activeElement?.closest<HTMLElement>(".clock-reference-comparison");
    const result = row?.dataset.reference && referenceChecks[row.dataset.reference];
    if (result && result !== "checking") {
      row.querySelector(".clock-reference-result")?.scrollIntoView({ block: "nearest" });
    }
  }, [referenceChecks]);

  React.useEffect(() => {
    const update = () => {
      if (!document.hidden) setNow(readClock());
    };
    const verify = () => {
      if (!document.hidden) void check();
    };
    const show = () => {
      update();
      if (performance.now() - lastAttempt.current >= REFRESH_INTERVAL) verify();
    };
    const goOffline = () => {
      request.current?.abort();
      request.current = null;
      setChecking(false);
      setSample(null);
      if (referenceRequests.size > 0) {
        const interrupted = abortReferenceChecks();
        setReferenceChecks(current => ({ ...current, ...Object.fromEntries(interrupted.map(id => [id, "unavailable" as const])) }));
      }
    };
    const tick = window.setInterval(update, 1_000);
    const initial = siteClockAllowed ? window.setTimeout(verify, 1_600) : undefined;
    const refresh = siteClockAllowed ? window.setInterval(verify, REFRESH_INTERVAL) : undefined;
    document.addEventListener("visibilitychange", show);
    if (siteClockAllowed) {
      window.addEventListener("online", verify);
      window.addEventListener("offline", goOffline);
    }
    return () => {
      window.clearInterval(tick);
      window.clearTimeout(initial);
      window.clearInterval(refresh);
      document.removeEventListener("visibilitychange", show);
      window.removeEventListener("online", verify);
      window.removeEventListener("offline", goOffline);
      request.current?.abort();
      request.current = null;
      abortReferenceChecks();
    };
  }, [abortReferenceChecks, check, referenceRequests, siteClockAllowed]);

  const siteEstimate = sample && currentClockEstimate(sample, now, MAX_SAMPLE_AGE);
  const reference = siteEstimate === null ? null : sample;
  const shownAt = siteEstimate ?? now.wall;
  const warn = reference !== null && Math.abs(reference.offsetMs) > 2_000;
  const status = warn ? "warn" : reference ? "ok" : checking ? "checking" : "unavailable";
  const format = React.useMemo(() => ({
    time: new Intl.DateTimeFormat(locale, { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" }),
    date: new Intl.DateTimeFormat(locale, { month: "2-digit", day: "2-digit" }),
    local: new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "medium", hourCycle: "h23" }),
    beijing: new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "medium", hourCycle: "h23", timeZone: "Asia/Shanghai" }),
    seconds: new Intl.NumberFormat(locale, { maximumFractionDigits: 1, signDisplay: "exceptZero" }),
    wholeSeconds: new Intl.NumberFormat(locale, { maximumFractionDigits: 0, signDisplay: "exceptZero" }),
  }), [locale]);
  const utc = formatUtc(now.wall);
  const matchingReferences = React.useMemo(() => sourceQuery.trim() ? searchClockReferences(sourceQuery) : null, [sourceQuery]);
  const title = zh ? "时间与校准" : "Clock details";
  const source = reference ? (zh ? "站点参考" : "SITE") : (zh ? "本机" : "LOCAL");
  const liveClockLabel = zh ? "官网时钟" : "Live clock";
  const guideLabel = zh ? "授时说明" : "Sync guide";
  const commandLabel = zh ? "查 NTP 时差" : "Check NTP offset";
  const copyUtc = async () => setCopyFailed(!await copyText(utc));
  const copyNtp = async (host: string, shortcut = false) =>
    setNtpCopy({ host, copied: await copyText(host, { feedback: false }), shortcut });
  const ntpCopyLabel = (host: string) => `${zh ? "复制" : "Copy"} ${host}`;
  const ntpCopyStatus = (host: string, shortcut = false) => {
    if (ntpCopy?.host !== host || ntpCopy.shortcut !== shortcut) return null;
    if (ntpCopy.copied) return zh ? "已复制" : "Copied";
    return zh ? "请选中地址手动复制" : "Select the address to copy it manually";
  };
  const showNtpCommand = (host: string) => {
    const commands = ntpCommands.current;
    if (!commands) return;
    setNtpHost(host);
    commands.open = true;
    ntpCommandSource.current?.focus({ preventScroll: true });
    ntpCommandSource.current?.scrollIntoView({ block: "center" });
  };
  const showComparison = (id?: string) => {
    const panel = comparisonPanel.current;
    if (!panel) return;
    panel.open = true;
    const target = id
      ? panel.querySelector<HTMLElement>(`[data-reference="${id}"]`)
      : comparisonHeading.current;
    target?.focus({ preventScroll: true });
    target?.scrollIntoView({ block: id ? "nearest" : "start" });
  };
  const compareSource = (id: string, probe: ClockProbe) => {
    showComparison(id);
    void checkReference(id, probe);
  };
  const renderQuickReference = ({ id, name, quickName, host, website, ntpGuide, quickLinkLabel, liveClock, browserCheck, scope }: typeof quickNtpReferences[number]) => {
    const linkLabel = quickLinkLabel?.[lang] ?? (liveClock ? liveClockLabel : guideLabel);
    const link = liveClock ? website : ntpGuide ?? website;
    return <li key={id}>
      <div className="clock-quick-source-heading">
        <strong>{quickName[lang]}</strong>
        <AButton variant="text" className="clock-quick-copy" icon={<CopyOutlined aria-hidden="true" />}
          aria-label={ntpCopyLabel(host)} title={ntpCopyLabel(host)} onClick={() => void copyNtp(host, true)} />
      </div>
      <code>{host}</code>
      {scope && <small className="clock-quick-scope">{scope[lang]}</small>}
      <div className="clock-quick-source-actions">
        <AButton variant="text" className="clock-quick-source" data-quick-reference={id}
          aria-controls={ntpCommandsId} aria-label={`${name[lang]} · ${commandLabel}`}
          onClick={() => showNtpCommand(host)}>{zh ? "NTP 命令" : "NTP command"}</AButton>
        <a href={localizeWebsite(link, lang)} target="_blank" rel="noopener noreferrer"
          aria-label={`${name[lang]} · ${linkLabel}`}>{linkLabel}</a>
        {siteClockAllowed && browserCheck && <AButton variant="text" className="clock-quick-web-check"
          aria-label={`${name[lang]} · ${zh ? "网页比对" : "Compare in browser"}`}
          onClick={() => compareSource(id, browserCheck.probe)}>{zh ? "网页比对" : "Web check"}</AButton>}
      </div>
      <span className="clock-quick-copy-status" role="status">{ntpCopyStatus(host, true)}</span>
    </li>;
  };
  const renderReference = ({ id, name, website, ntp, ntpGuide, liveClock, scope, browserCheck }: typeof clockReferences[number]) => {
    const linkLabel = liveClock ? liveClockLabel : (zh ? "官方说明" : "Official guide");
    const primaryNtp = ntp?.[0];
    return <li key={id} className="clock-reference" data-reference={id}>
      <div className="clock-reference-heading">
        <strong>{name[lang]}</strong>
        <a href={localizeWebsite(website, lang)} target="_blank" rel="noopener noreferrer"
          aria-label={`${name[lang]} · ${linkLabel}`}>{linkLabel}</a>
        {ntpGuide && <a href={localizeWebsite(ntpGuide, lang)} target="_blank" rel="noopener noreferrer"
          aria-label={`${name[lang]} · ${guideLabel}`}>{guideLabel}</a>}
        {primaryNtp && <AButton variant="text" className="clock-source-command"
          aria-label={`${name[lang]} · ${commandLabel}`} onClick={() => showNtpCommand(primaryNtp)}>{commandLabel}</AButton>}
        {siteClockAllowed && browserCheck && <AButton variant="text" className="clock-source-web-check"
          aria-label={`${name[lang]} · ${zh ? "网页比对" : "Compare in browser"}`}
          onClick={() => compareSource(id, browserCheck.probe)}>{zh ? "网页比对" : "Web check"}</AButton>}
        {scope && <small className="clock-reference-scope">{scope[lang]}</small>}
      </div>
      {ntp && <div className="clock-reference-addresses">
        {ntp.map(host => <div key={host} className="clock-reference-ntp">
          <button type="button" className="clock-reference-host"
            aria-controls={ntpCommandsId} aria-label={`${host} · ${commandLabel}`}
            onClick={() => showNtpCommand(host)}><code>{host}</code></button>
          <AButton variant="text" aria-label={ntpCopyLabel(host)} onClick={() => void copyNtp(host)}>
            {zh ? "复制" : "Copy"}
          </AButton>
          <span role="status">{ntpCopyStatus(host)}</span>
        </div>)}
      </div>}
    </li>;
  };
  const checkAllReferences = () => {
    showComparison();
    for (const { id, probe } of browserReferences) void checkReference(id, probe);
  };
  const checkingReferences = Object.values(referenceChecks).includes("checking");
  const referenceResults = browserReferences.map(({ id }) => referenceChecks[id]);
  const comparedCount = referenceResults.filter(result => typeof result === "object"
    && currentClockEstimate(result, now, MAX_SAMPLE_AGE) !== null).length;
  const unavailableCount = referenceResults.filter(result => result === "unavailable").length;
  const expiredCount = referenceResults.filter(result => typeof result === "object").length - comparedCount;
  const comparedSummary = checkingReferences ? (zh ? "正在比对…" : "Comparing…") : [
    comparedCount > 0 && (zh ? `${comparedCount} 个有效样本` : `${comparedCount} valid ${comparedCount === 1 ? "sample" : "samples"}`),
    unavailableCount > 0 && (zh ? `${unavailableCount} 个来源暂不可用` : `${unavailableCount} unavailable`),
    expiredCount > 0 && (zh ? `${expiredCount} 个样本已失效` : `${expiredCount} expired`),
  ].filter(Boolean).join(zh ? "，" : ", ");

  return <>
    <button
      type="button"
      className={`top-clock top-clock--${status}`}
      onClick={() => { setCopyFailed(false); setNtpCopy(null); setOpen(true); }}
      title={`${title} · ${source}`}
      aria-label={`${title} · ${source}`}
      aria-haspopup="dialog"
      aria-expanded={open}
    >
      <span className="top-clock__dot" aria-hidden="true" />
      <span className="top-overflow-label">{title}</span>
      <span className="top-clock__source">{source}</span>
      <span className="top-clock__date">{format.date.format(shownAt)}</span>
      <strong>{format.time.format(shownAt)}</strong>
      {warn && <span className="top-clock__warning">{zh ? "时间偏差" : "Clock skew"}</span>}
    </button>
    <Modal title={title} open={open} onCancel={close} footer={null} width={568} centered destroyOnHidden className="clock-details-modal">
      <dl className="clock-details">
        <div><dt>{zh ? "本机时间" : "Computer time"}</dt><dd>{format.local.format(now.wall)}</dd></div>
        <div><dt>{zh ? "本机 UTC" : "Computer time in UTC"}</dt><dd><code>{utc}</code></dd></div>
        {siteClockAllowed && <div><dt>{zh ? "站点参考时间" : "Site time estimate"}</dt><dd>
          {reference ? format.local.format(shownAt) : checking ? (zh ? "正在校验…" : "Checking…") : (zh ? "暂无可靠样本" : "No reliable sample")}
        </dd></div>}
        {reference && <div><dt>{zh ? "站点参考与本机的偏差" : "Site time minus computer time"}</dt>
          <dd>{format.seconds.format(reference.offsetMs / 1_000)} {zh ? "秒" : "s"}</dd></div>}
      </dl>
      <p className="clock-details-note">{siteClockAllowed
        ? (zh ? "站点参考取自托管响应的 HTTP Date，时间戳只记录到秒。" : "The site estimate uses the host’s HTTP Date, which has one-second resolution.")
        : (zh ? "离线版使用本机时间。" : "The offline edition uses the computer clock.")}</p>
      <div className="button-row clock-details-actions">
        <AButton variant="text" className="clock-reference-jump" onClick={() => {
          referencesHeading.current?.focus({ preventScroll: true });
          referencesHeading.current?.scrollIntoView({ block: "start" });
        }}>{zh ? "参考授时源" : "Sources"}</AButton>
        <AButton variant="filled" onClick={() => void copyUtc()}>{zh ? "复制 UTC" : "Copy UTC"}</AButton>
        {siteClockAllowed && <AButton variant="outlined" loading={checking} onClick={() => void check()}>
          {zh ? "重新校验" : "Recheck"}
        </AButton>}
      </div>
      {copyFailed && <p className="clock-details-note" role="status">{zh ? "请选中上方 UTC 时间手动复制。" : "Select the UTC value above to copy it."}</p>}
      <section className="clock-reference-section clock-reference-directory" aria-labelledby={referencesTitle}>
        <div className="clock-comparison-header">
          <h3 id={referencesTitle} ref={referencesHeading} tabIndex={-1}>{zh ? "参考授时源" : "Time sources"}</h3>
          {siteClockAllowed && <AButton variant="text" className="clock-comparison-jump" disabled={checkingReferences} onClick={checkAllReferences}>
            {zh ? "在网页内比对" : "Compare in browser"}
          </AButton>}
        </div>
        <ul className="clock-quick-sources" aria-label={zh ? "常用授时源" : "Common time sources"}>
          {primaryNtpReferences.map(renderQuickReference)}
        </ul>
        <p className="clock-details-note">{zh
          ? "官网时钟在新窗口查看。NTP 服务器地址可复制到系统设置，也可用终端命令查询时差。"
          : "Official web clocks open in a new tab. Copy an NTP address into your system settings or check the offset in your terminal."}</p>
        {siteClockAllowed && <details className="clock-network-references" ref={comparisonPanel}>
          <summary>
            {zh ? `网页时间比对（${browserReferences.length} 个来源）` : `Web clock comparison (${browserReferences.length} sources)`}
            {comparedSummary && <span className="clock-comparison-preview">{comparedSummary}</span>}
          </summary>
          <section aria-labelledby={comparisonTitle}>
            <div className="clock-comparison-header">
              <h3 id={comparisonTitle} ref={comparisonHeading} tabIndex={-1}>{zh ? "比对网络时间" : "Compare network time"}</h3>
              <AButton variant="outlined" className="clock-compare-all" disabled={checkingReferences} onClick={checkAllReferences}>
                {zh ? "一键比对" : "Compare all"}
              </AButton>
            </div>
            <p className="clock-details-note">{zh
              ? "点击比对后读取授时机构的网页时钟。可查看参考 UTC、北京时间、本机时差和往返耗时。样本有效期为 12 分钟。"
              : "Compare time from participating institutions’ web clocks. Results show estimated UTC, Beijing time, computer clock offset, and network round trip. Samples are valid for 12 minutes."}</p>
            <div className="clock-details-note clock-comparison-summary" role="status">{comparedSummary}</div>
            <ul className="clock-comparisons">
              {browserReferences.map(({ id, name, website, label, probe }) => {
                const result = referenceChecks[id];
                const checked = typeof result === "object";
                const estimate = checked ? currentClockEstimate(result, now, MAX_SAMPLE_AGE) : null;
                const checkLabel = result === "unavailable" ? (zh ? "重试" : "Retry")
                  : checked ? (zh ? "重新比对" : "Check again") : (zh ? "比对" : "Compare");
                return <li key={id} className="clock-reference-comparison" data-reference={id} tabIndex={-1}>
                  <div className="clock-comparison-header">
                    <a className="clock-comparison-source" href={localizeWebsite(website, lang)}
                      target="_blank" rel="noopener noreferrer" aria-label={name[lang]} title={name[lang]}>
                      {label[lang]}
                    </a>
                    <AButton variant="text" loading={result === "checking"} onClick={() => void checkReference(id, probe)}
                      aria-label={`${name[lang]} · ${checkLabel}`}>{checkLabel}</AButton>
                  </div>
                  {estimate !== null && <div className="clock-reference-live">
                    <div>{zh ? "参考 UTC" : "Reference UTC"} <time dateTime={formatUtc(estimate)}>{formatUtc(estimate)}</time></div>
                    <div>{zh ? "北京时间（UTC+8）" : "Beijing time (UTC+8)"} <time dateTime={formatUtc(estimate)}>{format.beijing.format(estimate)}</time></div>
                  </div>}
                  <div className="clock-reference-result" role="status">
                    {result === "checking" && (zh ? "正在获取时间样本…" : "Reading time sample…")}
                    {result === "unavailable" && (zh ? "暂无可靠样本，可重试。" : "No reliable sample. Try again.")}
                    {checked && estimate === null && (zh ? "时间样本已失效，请重新比对。" : "Sample expired. Compare again.")}
                    {checked && estimate !== null && <>
                      <span>{zh ? "采样 UTC" : "UTC at check"} <code>{formatUtc(result.checkedAt + result.offsetMs)}</code></span>
                      <span>{zh ? "网络往返耗时" : "Network round trip"} <strong>{Math.round(result.roundTripMs)} ms</strong></span>
                      {reference && <span className="clock-reference-site-offset">
                        {zh ? "参考时间减站点估算（约）" : "Reference minus site estimate (approx.)"}{" "}
                        <strong>{format.wholeSeconds.format((result.offsetMs - reference.offsetMs) / 1_000)} {zh ? "秒" : "s"}</strong>
                      </span>}
                      <span>{zh ? "参考时间减本机时间" : "Reference minus computer time"} <strong>{format.seconds.format(result.offsetMs / 1_000)} {zh ? "秒" : "s"}</strong></span>
                    </>}
                  </div>
                </li>;
              })}
            </ul>
          </section>
        </details>}
        <NtpOffsetCommands id={ntpCommandsId} lang={lang} host={ntpHost} onHostChange={setNtpHost}
          detailsRef={ntpCommands} sourceRef={ntpCommandSource} />
        <details className="clock-more-references clock-extra-shortcuts">
          <summary>{zh ? "其他常用授时源" : "Other common time sources"}</summary>
          <ul className="clock-quick-sources">{otherNtpReferences.map(renderQuickReference)}</ul>
        </details>
        <details className="clock-more-references clock-time-scales">
          <summary>{zh ? "官方时间基准与公报" : "Official time scales and bulletins"}</summary>
          <ul className="clock-references">
            {timeScaleReferences.map(({ name, scope, url }) => <li key={url} className="clock-reference">
              <div className="clock-reference-heading">
                <a href={url} target="_blank" rel="noopener noreferrer">{name[lang]}</a>
                <small className="clock-reference-scope">{typeof scope === "string" ? scope : scope[lang]}</small>
              </div>
            </li>)}
          </ul>
        </details>
        <Input className="clock-source-search" inputMode="search" allowClear value={sourceQuery}
          aria-label={zh ? "搜索授时源" : "Search time sources"}
          placeholder={zh ? "搜索中国时间同步、微软或 NTP 地址" : "Search by provider, time standard or NTP address"}
          onChange={event => setSourceQuery(event.target.value)} />
        {matchingReferences !== null ? <>
          <p className="clock-details-note clock-source-count" role="status">{matchingReferences.length
            ? (zh ? `${matchingReferences.length} 个匹配来源` : `${matchingReferences.length} matching ${matchingReferences.length === 1 ? "source" : "sources"}`)
            : (zh ? "没有匹配的授时源。" : "No matching time sources.")}</p>
          {matchingReferences.length > 0 && <ul className="clock-references">{matchingReferences.map(renderReference)}</ul>}
        </> : <>
          <ul className="clock-references">{featuredReferences.map(renderReference)}</ul>
          <details className="clock-more-references">
            <summary>{zh ? `更多授时源（${moreReferences.length}）` : `More time sources (${moreReferences.length})`}</summary>
            <ul className="clock-references">{moreReferences.map(renderReference)}</ul>
          </details>
        </>}
      </section>
    </Modal>
  </>;
}
