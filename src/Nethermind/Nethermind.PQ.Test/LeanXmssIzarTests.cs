// SPDX-FileCopyrightText: 2026 Demerzel Solutions Limited
// SPDX-License-Identifier: LGPL-3.0-only

using System.Text.Json;
using Nethermind.PQ.Ethereum.LeanXmss;
using NUnit.Framework;

namespace Nethermind.PQ.Test;

[Parallelizable(ParallelScope.All)]
public class LeanXmssIzarTests
{
    private const string AttestationChecksum = "0481bb9de815fc1b0232a2be91f3d17f9810f711d87544f4ce282506b5009a10";
    private const string ProposerBuilderChecksum = "74420668ef1618e5c8887c6949e0a6f4d974a94255d13b5d85873fa2bfff0a34";

    [Test]
    public void AttestationVectors()
    {
        (byte[] signingRoot, List<(byte[] Pubkey, byte[] Signature)> participants) = LoadAttestation();
        AssertSigningRoot(signingRoot, "attestation");
        Assert.That(participants.Count, Is.EqualTo(4));

        foreach ((byte[] pubkey, byte[] signature) in participants)
            AssertValidSignature(pubkey, signingRoot, signature, "attestation");

        // Reject mismatched public keys, swapped key halves (parameter || root), and corrupted padding.
        using (Assert.EnterMultipleScope())
        {
            for (int i = 0; i < participants.Count; i++)
            {
                byte[] wrongPubkey = participants[(i + 1) % participants.Count].Pubkey;
                Assert.That(LeanXmss.Verify(wrongPubkey, signingRoot, participants[i].Signature), Is.False, $"mismatched pubkey {i}");

                byte[] swappedPubkey = [.. participants[i].Pubkey[20..], .. participants[i].Pubkey[..20]];
                Assert.That(LeanXmss.Verify(swappedPubkey, signingRoot, participants[i].Signature), Is.False, $"swapped key halves {i}");
            }

            byte[] modifiedRoot = (byte[])signingRoot.Clone();
            modifiedRoot[^1] ^= 1;
            Assert.That(LeanXmss.Verify(participants[0].Pubkey, modifiedRoot, participants[0].Signature), Is.False, "modified trailing zero byte");
        }

        // Shared-message batch verification (with valid and mismatched/corrupted entries).
        int count = participants.Count;
        byte[] keys = new byte[count * LeanXmss.PublicKeySize];
        byte[] signatures = new byte[count * LeanXmss.SignatureSize];
        for (int i = 0; i < count; i++)
        {
            participants[i].Pubkey.CopyTo(keys, i * LeanXmss.PublicKeySize);
            participants[i].Signature.CopyTo(signatures, i * LeanXmss.SignatureSize);
        }

        bool[] allValid = new bool[count];
        LeanXmss.VerifyBatch(keys, signingRoot, signatures, allValid);
        Assert.That(allValid.All(v => v), Is.True, "shared-message batch all valid");

        // Flip a signature byte in lane 1 and swap pubkey in lane 2.
        signatures[LeanXmss.SignatureSize + 40] ^= 1;
        participants[0].Pubkey.CopyTo(keys, 2 * LeanXmss.PublicKeySize);
        bool[] mixedResults = [false, true, true, false];
        LeanXmss.VerifyBatch(keys, signingRoot, signatures, mixedResults);
        Assert.That(mixedResults, Is.EqualTo(new[] { true, false, false, true }), "shared-message batch mixed");
    }

    [Test]
    public void ProposerAndBuilderVectors()
    {
        (IzarVector proposer, IzarVector builder) = LoadProposerAndBuilder();
        foreach ((string role, IzarVector vector) in new[] { ("proposer", proposer), ("builder", builder) })
        {
            AssertSigningRoot(vector.SigningRoot, role);
            AssertValidSignature(vector.Pubkey, vector.SigningRoot, vector.Signature, role);
        }

        // Cross-reject mismatched messages, keys, signatures, and swapped key halves.
        using (Assert.EnterMultipleScope())
        {
            Assert.That(LeanXmss.Verify(proposer.Pubkey, builder.SigningRoot, proposer.Signature), Is.False, "proposer sig on builder root");
            Assert.That(LeanXmss.Verify(builder.Pubkey, proposer.SigningRoot, builder.Signature), Is.False, "builder sig on proposer root");
            Assert.That(LeanXmss.Verify(proposer.Pubkey, proposer.SigningRoot, builder.Signature), Is.False, "builder sig under proposer key");
            Assert.That(LeanXmss.Verify(builder.Pubkey, builder.SigningRoot, proposer.Signature), Is.False, "proposer sig under builder key");
            Assert.That(LeanXmss.Verify([.. proposer.Pubkey[20..], .. proposer.Pubkey[..20]], proposer.SigningRoot, proposer.Signature), Is.False, "proposer swapped key halves");
            Assert.That(LeanXmss.Verify([.. builder.Pubkey[20..], .. builder.Pubkey[..20]], builder.SigningRoot, builder.Signature), Is.False, "builder swapped key halves");
        }
    }

    [Test]
    public void DifferentMessageBatchVerification()
    {
        (byte[] attRoot, List<(byte[] Pubkey, byte[] Signature)> participants) = LoadAttestation();
        (IzarVector proposer, IzarVector builder) = LoadProposerAndBuilder();

        List<(byte[] Pubkey, byte[] Message, byte[] Signature, bool Expected)> entries =
        [
            (proposer.Pubkey, proposer.SigningRoot, proposer.Signature, true),
            (builder.Pubkey, builder.SigningRoot, builder.Signature, true),
            (participants[0].Pubkey, attRoot, participants[0].Signature, true),
            (participants[1].Pubkey, attRoot, participants[1].Signature, true),
            // Mismatched signature (wrong participant)
            (participants[2].Pubkey, attRoot, participants[3].Signature, false),
            // Wrong message (proposer root with builder signature)
            (builder.Pubkey, proposer.SigningRoot, builder.Signature, false),
            // Swapped key halves (root || parameter)
            ([.. proposer.Pubkey[20..], .. proposer.Pubkey[..20]], proposer.SigningRoot, proposer.Signature, false),
            (participants[3].Pubkey, attRoot, participants[3].Signature, true),
        ];

        int count = entries.Count;
        byte[] keys = new byte[count * LeanXmss.PublicKeySize];
        byte[] messages = new byte[count * LeanXmss.MessageSize];
        byte[] signatures = new byte[count * LeanXmss.SignatureSize];
        bool[] expected = new bool[count];
        for (int i = 0; i < count; i++)
        {
            entries[i].Pubkey.CopyTo(keys, i * LeanXmss.PublicKeySize);
            entries[i].Message.CopyTo(messages, i * LeanXmss.MessageSize);
            entries[i].Signature.CopyTo(signatures, i * LeanXmss.SignatureSize);
            expected[i] = entries[i].Expected;
        }

        foreach (int threads in new[] { 1, 0 })
        {
            bool[] results = expected.Select(v => !v).ToArray();
            LeanXmss.VerifyBatch(keys, messages, signatures, results, threads);
            Assert.That(results, Is.EqualTo(expected), $"different-message batch threads={threads}");
        }
    }

    private sealed record IzarVector(byte[] Pubkey, byte[] SigningRoot, byte[] Signature);

    private static (byte[] SigningRoot, List<(byte[] Pubkey, byte[] Signature)> Participants) LoadAttestation()
    {
        using JsonDocument doc = JsonDocument.Parse(TestData.ReadVerifiedData(Path.Combine("Izar", "attestation.json"), AttestationChecksum));
        byte[] signingRoot = Hex(doc.RootElement.GetProperty("signingRoot"));
        List<(byte[] Pubkey, byte[] Signature)> participants = [];
        foreach (JsonElement item in doc.RootElement.GetProperty("participants").EnumerateArray())
            participants.Add((Hex(item.GetProperty("pubkey")), Hex(item.GetProperty("signature"))));
        return (signingRoot, participants);
    }

    private static (IzarVector Proposer, IzarVector Builder) LoadProposerAndBuilder()
    {
        using JsonDocument doc = JsonDocument.Parse(TestData.ReadVerifiedData(Path.Combine("Izar", "proposer-builder.json"), ProposerBuilderChecksum));
        static IzarVector Read(JsonElement el) =>
            new(Hex(el.GetProperty("pubkey")), Hex(el.GetProperty("signingRoot")), Hex(el.GetProperty("signature")));
        return (Read(doc.RootElement.GetProperty("proposer")), Read(doc.RootElement.GetProperty("builder")));
    }

    private static byte[] Hex(JsonElement element) => Convert.FromHexString(element.GetString().AsSpan(2));

    private static void AssertSigningRoot(byte[] signingRoot, string label)
    {
        using (Assert.EnterMultipleScope())
        {
            Assert.That(signingRoot.Length, Is.EqualTo(LeanXmss.MessageSize), $"{label} signingRoot length");
            Assert.That(signingRoot.AsSpan(32).ToArray(), Is.EqualTo(new byte[8]), $"{label} trailing zero bytes");
        }
    }

    private static void AssertValidSignature(byte[] pubkey, byte[] signingRoot, byte[] signature, string label)
    {
        using (Assert.EnterMultipleScope())
        {
            Assert.That(pubkey.Length, Is.EqualTo(LeanXmss.PublicKeySize), $"{label} pubkey length");
            Assert.That(signature.Length, Is.EqualTo(LeanXmss.SignatureSize), $"{label} signature length");
            Assert.That(LeanXmss.Verify(pubkey, signingRoot, signature), Is.True, $"{label} verify");
        }
    }
}
