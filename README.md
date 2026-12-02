# nX-U8_IDA

基于前人研究与官方手册,完全vibe生成的nX-U8/100与nX-U16/100架构IDA loader与processor.

## 使用

需要IDA Pro 9.5+.

运行`install.ps1`即可安装.

## 为什么?

已经有同架构的Ghidra处理器了,包括不少disassembler,为什么要造个轮子呢?

1. 整合进工作流.IDA更熟悉一些,并且有官方的PTC MCP支持.
2. 跳转表之类的识别,更好的xref等.
3. 很多disas没有遵守ISA手册的格式,并且会把数据段当成代码.Ghidra似乎也有这样的问题.

## 附赠

从各种地方收集来的fx-991cnx VerC的符号.

## LICENSE

AGPL-3.0
