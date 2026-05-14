'''
Jinshan Duan

| From: "Enabling Collaborative and Fine-Grained Access Control over Encrypted Data"
| Published in: 2026
| Notes: Implemented the full scheme as described in Section 4; includes threshold decryption functionality
|
| type:           ciphertext-policy attribute-based encryption
| setting:        Pairing, Threshold

:Authors:         Jinshan Duan
:Date:            05/2026
'''


from charm.toolbox.msp import MSP
from charm.toolbox.pairinggroup import PairingGroup, ZR, G1, G2, GT, pair
from charm.toolbox.ABEnc import ABEnc

debug = False

class ThresholdFABEO26CPABE(ABEnc):
    def __init__(self, group_obj, n, t, verbose=False):
        """
        n: total number of users
        t: minimum number of users required for decryption (threshold)
        """
        ABEnc.__init__(self)
        self.name = "TFABEO CP-ABE"
        self.group = group_obj
        self.util = MSP(self.group, verbose)
        self.n = n  # total number of users
        self.t = t  # threshold
        if t > n:
            raise ValueError("threshold t cannot be greater than total users n")

    def generate_shamir_shares(self, secret, t, n):
        """Generate Shamir secret sharing shares"""
        # generate degree-(t-1) polynomial f(x) = secret + a1*x + ... + a_{t-1}*x^{t-1}
        coefficients = [secret]  # constant term is secret
        for i in range(1, t):
            coeff = self.group.random(ZR)
            coefficients.append(coeff)

        # generate shares for each user (1..n)
        shares = {}
        for i in range(1, n+1):
            # compute f(i)
            share_value = self.group.init(ZR, 0)
            for power in range(t):
                share_value += coefficients[power] * (self.group.init(ZR, i) ** power)
            shares[i] = share_value

        return shares

    def lagrange_coefficient(self, i, S):
        """Compute Lagrange coefficient λ_i,S,0"""
        # λ_i,S,0 = ∏_{j∈S, j≠i} (0 - j) / (i - j)
        numerator = self.group.init(ZR, 1)
        denominator = self.group.init(ZR, 1)

        for j in S:
            if j != i:
                # numerator: (0 - j) = -j
                numerator *= (self.group.init(ZR, 0) - self.group.init(ZR, j))
                # denominator: (i - j)
                denominator *= (self.group.init(ZR, i) - self.group.init(ZR, j))

        if denominator == 0:
            raise ValueError("Lagrange coefficient computation error: denominator is zero")

        return numerator / denominator

    def setup(self):
        """System setup, generate master public key and master secret key shares"""
        if debug:
            print('\nthreshold Setup algorithm:\n')

        # MNT224 is an asymmetric pairing curve, G1 and G2 are different groups
        # g1 in G1, g2 in G2
        g1 = self.group.random(G1)
        g2 = self.group.random(G2)

        # compute pairing e(g1, g2)
        e_g1_g2 = pair(g1, g2)

        # select master secret key α
        alpha = self.group.random(ZR)

        # generate Shamir secret sharing shares
        alpha_shares = self.generate_shamir_shares(alpha, self.t, self.n)

        # master public key
        pk = {
            'g1': g1,          # G1 generator
            'g2': g2,          # G2 generator
            'e_g1_g2_alpha': e_g1_g2 ** alpha,  # e(g1, g2)^α
            'n': self.n,
            't': self.t
        }

        # master secret key shares (each user gets one share)
        msk_shares = {}
        for i in range(1, self.n+1):
            msk_shares[i] = {'alpha_i': alpha_shares[i]}

        return pk, msk_shares

    def keygen(self, pk, msk_share, authority_id, attr_list):
        """User i generates partial secret key for their attribute set"""
        if debug:
            print(f'\nuser {authority_id} KeyGen algorithm:\n')

        # get α_i from master secret key share
        alpha_i = msk_share['alpha_i']

        # select random number r
        r = self.group.random(ZR)

        # sk3 = g2^r (in G2)
        sk3 = pk['g2'] ** r

        # compute H(attr)^r for each attribute (in G1, since hash to G1)
        sk_attrs = {}
        for attr in attr_list:
            attrHash = self.group.hash(attr, G1)
            sk_attrs[attr] = attrHash ** r  # H(u)^r in G1

        # compute sk1 = g1^{α_i} * H(|U|+1)^r (in G1)
        # H(|U|+1) hash to G1
        bHash = self.group.hash(str(self.group.order()+1), G1)
        sk1 = (pk['g1'] ** alpha_i) * (bHash ** r)

        # return partial secret key
        return {
            'authority_id': authority_id,
            'attr_list': attr_list,
            'sk3': sk3,        # sk3 = g2^r in G2
            'sk_attrs': sk_attrs,  # sk2,u = H(u)^r in G1
            'sk1': sk1       # sk1 = g1^{α_i} * H(|U|+1)^r in G1
        }

    def encrypt(self, pk, msg, policy_str):
        """Encrypt message"""
        if debug:
            print('\nencryption algorithm:\n')

        # parse policy
        policy = self.util.createPolicy(policy_str)
        mono_span_prog = self.util.convert_policy_to_msp(policy)
        num_cols = self.util.len_longest_row

        # select random numbers
        s0 = self.group.random(ZR)  # master secret s1
        s1 = self.group.random(ZR)  # s'

        # compute ciphertext components
        # ct1 = g2^{s0} in G2 (using G2 generator)
        ct1 = pk['g2'] ** s0

        # ct2 = g2^{s1} in G2 (assuming tau=1)
        ct2 = pk['g2'] ** s1

        # build secret sharing vector v
        v = [s0]
        for i in range(num_cols-1):
            v.append(self.group.random(ZR))

        # compute attribute-related ciphertext
        # H(|U|+1) hash to G1
        bHash = self.group.hash(str(self.group.order()+1), G1)
        ct_attrs = {}

        for attr, row in mono_span_prog.items():
            attr_stripped = self.util.strip_index(attr)
            # H(π(i)) hash to G1
            attrHash = self.group.hash(attr_stripped, G1)

            # compute M_i·(s0||v)^T
            len_row = len(row)
            Mivtop = sum(row[i] * v[i] for i in range(len_row))

            # ct3,i = H(|U|+1)^{M_i·(s0||v)} * H(π(i))^{s1} in G1
            ct_attrs[attr] = (bHash ** Mivtop) * (attrHash ** s1)

        # compute ct4 = e(g1, g2)^{α·s0} * μ in GT
        Cp = (pk['e_g1_g2_alpha'] ** s0) * msg

        return {
            'policy': policy,
            'ct1': ct1,        # ct1 = g2^{s0} in G2
            'ct2': ct2,        # ct2 = g2^{s1} in G2
            'ct_attrs': ct_attrs,  # ct3,i in G1
            'Cp': Cp,          # ct4 in GT
            'mono_span_prog': mono_span_prog,
            'v': v
        }

    def partial_decrypt(self, pk, ctxt, partial_key):
        """
        Partial decryption: optimized version, pairing count reduced from O(I) to O(1)
        """
        if debug:
            print(f'\nuser {partial_key["authority_id"]} partial decryption algorithm:\n')

        # check if attributes satisfy the policy
        nodes = self.util.prune(ctxt['policy'], partial_key['attr_list'])
        if not nodes:
            print(f"user {partial_key['authority_id']}: policy not satisfied")
            return None

        prod_sk2 = self.group.init(G1, 1)  # accumulate sk2 (H(u)^r) in G1
        prod_ct3 = self.group.init(G1, 1)  # accumulate ct3 in G1

        for node in nodes:
            attr = node.getAttributeAndIndex()
            attr_stripped = self.util.strip_index(attr)

            if attr_stripped in partial_key['sk_attrs']:
                prod_sk2 *= partial_key['sk_attrs'][attr_stripped]  # G1 multiplication

            if attr in ctxt['ct_attrs']:
                prod_ct3 *= ctxt['ct_attrs'][attr]  # G1 multiplication

        # only 3 pairings
        # e(sk1, ct1)
        e_sk1_ct1 = pair(partial_key['sk1'], ctxt['ct1'])

        # e(∏ sk2, ct2) and e(∏ ct3, sk3)
        e_prod_sk2_ct2 = pair(prod_sk2, ctxt['ct2'])
        e_prod_ct3_sk3 = pair(prod_ct3, partial_key['sk3'])

        # compute partial decryption value d_i
        d_i = e_sk1_ct1 * (e_prod_sk2_ct2 / e_prod_ct3_sk3)

        return {
            'authority_id': partial_key['authority_id'],
            'd_i': d_i,
            'nodes': nodes
        }

    def combine(self, pk, ctxt, partial_decryptions):
        """Combine partial decryption results, recover message"""
        if debug:
            print('\ncombine algorithm:\n')

        # check if there are enough decryption shares
        if len(partial_decryptions) < self.t:
            raise ValueError(f"need at least {self.t} users for decryption, currently only {len(partial_decryptions)}")


        print(f"Combining with {len(partial_decryptions)} partial decryptions")
        print(f"n={self.n}, t={self.t}")
        # extract authority user IDs and partial decryption values
        S = [pd['authority_id'] for pd in partial_decryptions]
        d_values = {pd['authority_id']: pd['d_i'] for pd in partial_decryptions}

        # compute Lagrange interpolation combination
        B = self.group.init(GT, 1)
        for i in S:
            # compute Lagrange coefficient λ_i,S,0
            lambda_i = self.lagrange_coefficient(i, S)

            # compute d_i^{λ_i}
            B *= d_values[i] ** lambda_i

        # recover message: μ = ct4 / B
        msg = ctxt['Cp'] / B

        return msg