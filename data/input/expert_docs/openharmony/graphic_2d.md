# graphic_graphic_2d 安全约束

graphic_graphic_2d 是 OpenHarmony 图形子系统核心仓，提供 Render Service、Drawing、Animation、Effect、Display 与 Memory Management 等模块；Render Service 将 ArkUI 控件描述转换为绘制树并执行渲染策略，Drawing 提供 2D/3D 渲染与渲染引擎管理能力。本文件汇总该子系统的安全经验。

## 约束 (Constraint)

graphic_graphic_2d 对所有图形 buffer 读写必须按已校验的宽高与步长计算偏移，必须防止整数溢出导致的越界读写；Surface 与 Canvas 对象在跨进程或异步渲染期间必须显式持有引用，必须禁止释放后访问。跨进程渲染 IPC 必须校验调用方权限与句柄归属，GPU/HDI 边界入参必须校验类型与范围。

## 原理 (Principle)

graphic_graphic_2d 的核心风险来自图形 buffer 的边界与生命周期：宽高、步长、缩放参数计算偏移时一旦整数溢出就会越界读写；Surface/Canvas 在异步渲染或跨进程共享时被释放会导致 use-after-free。防御原则是“先校验边界、再持引用、后渲染”——所有 buffer 访问先校验尺寸与偏移；共享对象在异步任务期间保持引用；图片、字体、路径等外部解析输入必须以受限状态机解析并限制最大尺寸。

## 案例 (Case)

某次图片解码模块在解析外部图片尺寸时未校验宽高乘积，整数溢出导致后续 buffer 分配过小，写入时发生 buffer 越界写。根因是解码器直接信任图片头声明尺寸且未做乘法溢出检查。修复方式是在分配 buffer 前对宽高与通道数乘积做溢出检查并限制最大像素数，排除条件为尺寸来自可信来源且已通过上层校验。

## 流程 (Process)

审计 graphic_graphic_2d 漏洞时按以下流程执行：先枚举所有 buffer 读写与偏移计算点检查整数溢出；再检查 Surface/Canvas 在异步与跨进程场景的生命周期引用；接着审计图片、字体、路径解析的状态机与最大尺寸限制；最后核对跨进程渲染 IPC 的权限校验与 GPU/HDI 边界入参校验。
