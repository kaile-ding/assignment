# 密码算法软件实现与优化

Cryptographic Algorithm Software Implementation and Optimization

---

## 项目概述 / Overview

本项目包含两个作业的实现：

- **作业3 — 对称密码算法软件实现与优化**
  - SM4、AES、GIFT、TWINE 四种对称密码的基本实现
  - T-table、SIMD Shuffle、最新指令集（AES-NI、SM4E）等优化方法
  - CTR、GCM（含GHASH）、XTS 工作模式的软件优化实现

- **作业4 — SM3密码杂凑算法软件实现与优化**
  - 基于SIMD寄存器和通用寄存器混合的SM3优化实现
  - 覆盖ARM64（NEON）和x86（AVX2/AVX-512）两种架构

---

## 目录结构 / Directory Structure

```
├── CMakeLists.txt              # CMake构建系统
├── README.md                   # 本文件
├── requirements.txt            # Python依赖
├── setup_venv.bat / .sh        # 虚拟环境安装脚本
├── cmake/
│   └── arch_detect.cmake       # CPU指令集检测
├── include/
│   ├── common.h                # 公共类型与宏
│   ├── cpu_features.h          # CPU特性检测API
│   └── cipher_api.h            # 统一密码接口
├── src/
│   ├── common/                 # 公共工具（CPU检测、计时等）
│   ├── sm4/                    # SM4（ref / T-table / AVX2 / ARM）
│   ├── aes/                    # AES（ref / T-table / AES-NI / ARM）
│   ├── gift/                   # GIFT（ref / bitslice）
│   ├── twine/                  # TWINE（ref / bitslice）
│   ├── modes/                  # CTR / GCM+GHASH / XTS
│   └── sm3/                    # SM3（ref / AVX2 / AVX-512 / ARM NEON）
├── tests/                      # 单元测试与基准测试
├── scripts/
│   └── verify.py               # Python交叉验证脚本
└── docker/                     # Docker环境（ARM交叉编译）
```

---

## 构建与运行 / Build & Run

### 前置条件
- CMake ≥ 3.16
- C编译器：GCC/Clang（Linux/macOS）或 MinGW/MSVC（Windows）
- x86平台：支持AVX2/AVX-512的CPU（可选）
- ARM平台：ARMv8-A + NEON（可选）

### 构建

```bash
# Linux / macOS
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)

# Windows (MinGW)
cmake -B build -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

### 运行测试

```bash
./build/run_tests
```

### 运行性能基准

```bash
./build/run_bench
```

---

## 虚拟环境 / Virtual Environment

用于Python交叉验证和测试向量生成：

```bash
# Windows
setup_venv.bat

# Linux/macOS
chmod +x setup_venv.sh
./setup_venv.sh
```

激活后运行验证：

```bash
python scripts/verify.py --build
```

---

## 优化方法概览 / Optimization Methods

| 算法     | 方法1            | 方法2                | 方法3 (Bonus)      |
|----------|------------------|----------------------|--------------------|
| **SM4**  | T-table (4×256)  | AVX2 SIMD (8路并行)  | ARM NEON / SM4E    |
| **AES**  | T-table (Te0-Te3)| AES-NI 指令          | ARM AESE/AESMC     |
| **GIFT** | Bitslicing       | SIMD CTR并行         | —                  |
| **TWINE**| Bitslicing       | SIMD CTR并行         | —                  |
| **SM3**  | GPR循环展开      | AVX2 (8路SIMD)      | AVX-512 (16路) / ARM NEON (4路) |

### 工作模式优化
- **CTR**: 支持多块并行加密（利用 encrypt_blocks 接口）
- **GCM**: GHASH使用PCLMULQDQ（x86）/ PMULL（ARM）优化
- **XTS**: GF(2^128)乘法优化，密文挪用支持

---

## 测试向量 / Test Vectors

| 算法   | 标准                |
|--------|---------------------|
| SM4    | GB/T 32907-2016     |
| AES    | NIST FIPS 197       |
| GIFT   | 论文规范向量         |
| TWINE  | SAC 2012论文向量     |
| SM3    | GB/T 32905-2016     |
| GCM    | NIST SP 800-38D     |
| XTS    | IEEE Std 1619-2018  |

---

## 性能数据 / Performance

（在目标平台上运行 `run_bench` 获取实际数据）

预期相对性能（相对于参考实现的加速比）：

| 算法    | 优化方法    | 加速比（预期） |
|---------|-------------|---------------|
| SM4     | T-table     | ~4×           |
| SM4     | AVX2 SIMD   | ~20×          |
| AES-128 | T-table     | ~5×           |
| AES-128 | AES-NI      | ~50×          |
| SM3     | AVX2        | ~5×           |
| SM3     | AVX-512     | ~8×           |

---

## 许可 / License

本项目仅用于教育目的。Educational use only.

## 参考文献 / References

1. GB/T 32907-2016, SM4分组密码算法
2. GB/T 32905-2016, SM3密码杂凑算法
3. NIST FIPS 197, Advanced Encryption Standard (AES)
4. Banik et al., GIFT: A Small Present, CHES 2017
5. Suzaki et al., TWINE: A Lightweight Block Cipher, SAC 2012
6. NIST SP 800-38A, Recommendation for Block Cipher Modes: CTR
7. NIST SP 800-38D, Recommendation for Block Cipher Modes: GCM
8. IEEE Std 1619-2018, XTS Mode
