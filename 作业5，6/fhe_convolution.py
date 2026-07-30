import numpy as np
import tenseal as ts


def plaintext_conv2d(input_mat, kernel):
    H, W = input_mat.shape
    Kh, Kw = kernel.shape
    out_h, out_w = H - Kh + 1, W - Kw + 1
    output = np.zeros((out_h, out_w))
    for i in range(out_h):
        for j in range(out_w):
            output[i, j] = np.sum(input_mat[i:i+Kh, j:j+Kw] * kernel)
    return output


class Simulator:
    def __init__(self, slots=64):
        self.slots = slots
        self.rotations = []

    def encrypt(self, data):
        ct = np.zeros(self.slots)
        ct[:len(data)] = data
        return ct

    def rotate(self, ct, steps):
        steps = steps % self.slots
        if steps == 0:
            return ct.copy()
        self.rotations.append(steps)
        return np.roll(ct, -steps)

    def reset(self):
        self.rotations = []


def conv_naive(sim, data, kernel):
    sim.reset()
    ct = sim.encrypt(data)
    result = np.zeros(sim.slots)
    for kr in range(3):
        for kc in range(3):
            w = kernel[kr, kc]
            if abs(w) < 1e-12:
                continue
            offset = kr * 4 + kc
            r = ct if offset == 0 else sim.rotate(ct, offset)
            mask = np.zeros(sim.slots)
            mask[[0, 1, 4, 5]] = w
            result += r * mask
    out = np.array([[result[0], result[1]], [result[4], result[5]]])
    return out, len(sim.rotations), sorted(set(sim.rotations))


def conv_decomposed(sim, data, kernel):
    sim.reset()
    ct = sim.encrypt(data)
    result = np.zeros(sim.slots)
    col_cts = {0: ct}
    for kc in [1, 2]:
        if not np.allclose(kernel[:, kc], 0):
            col_cts[kc] = sim.rotate(ct, kc)
    for kc, col_ct in col_cts.items():
        for kr, offset in [(0, 0), (1, 4), (2, 8)]:
            w = kernel[kr, kc]
            if abs(w) < 1e-12:
                continue
            r = col_ct if offset == 0 else sim.rotate(col_ct, offset)
            mask = np.zeros(sim.slots)
            mask[[0, 1, 4, 5]] = w
            result += r * mask
    out = np.array([[result[0], result[1]], [result[4], result[5]]])
    return out, len(sim.rotations), sorted(set(sim.rotations))


def main():
    input_4x4 = np.array([
        [1, 2, 3, 4],
        [5, 6, 7, 8],
        [9, 10, 11, 12],
        [13, 14, 15, 16]
    ], dtype=np.float64)
    kernel = np.array([
        [1, 0, -1],
        [1, 0, -1],
        [1, 0, -1]
    ], dtype=np.float64)
    full_kernel = np.ones((3, 3))

    # 作业5: 真FHE
    ctx = ts.context(ts.SCHEME_TYPE.CKKS, poly_modulus_degree=8192,
                     coeff_mod_bit_sizes=[60, 40, 40, 60])
    ctx.global_scale = 2**40
    ctx.generate_galois_keys()
    enc, nb = ts.im2col_encoding(ctx, input_4x4, 3, 3, stride=1)
    enc_res = enc.conv2d_im2col(kernel, nb)
    fhe_out = np.array([[enc_res.decrypt()[0], enc_res.decrypt()[1]],
                         [enc_res.decrypt()[2], enc_res.decrypt()[3]]])

    expected = plaintext_conv2d(input_4x4, kernel)

    sim = Simulator()
    data = input_4x4.flatten()
    out_a, cnt_a, off_a = conv_naive(sim, data, kernel)
    out_b, cnt_b, off_b = conv_decomposed(sim, data, kernel)
    _, cnt_a_full, off_a_full = conv_naive(sim, data, full_kernel)
    _, cnt_b_full, off_b_full = conv_decomposed(sim, data, full_kernel)

    print(f"  明文结果:        {expected.flatten()}")
    print(f"  密文结果:        {[round(x,6) for x in fhe_out.flatten()]}")
    print(f"  最大误差:        {np.max(np.abs(fhe_out - expected)):.2e}")

    print(f"  {'':<16} {'核类型':<12} {'次数':<6} {'偏移种类':<8} {'偏移列表'}")
    print(f"  {'基础版':<16} {'稀疏(6非零)':<12} {cnt_a:<6} {len(off_a):<8} {off_a}")
    print(f"  {'行列分解':<16} {'稀疏(6非零)':<12} {cnt_b:<6} {len(off_b):<8} {off_b}")
    print(f"  {'基础版':<16} {'全权重(9非零)':<12} {cnt_a_full:<6} {len(off_a_full):<8} {off_a_full}")
    print(f"  {'行列分解':<16} {'全权重(9非零)':<12} {cnt_b_full:<6} {len(off_b_full):<8} {off_b_full}")



if __name__ == "__main__":
    main()
