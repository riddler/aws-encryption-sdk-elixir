defmodule AwsEncryptionSdk.Keyring.RawRsaWarningTest do
  # Not async: the once-per-node record and the module log level are global.
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias AwsEncryptionSdk.AlgorithmSuite
  alias AwsEncryptionSdk.Client
  alias AwsEncryptionSdk.Cmm.Default
  alias AwsEncryptionSdk.Keyring.{Multi, RawRsa}
  alias AwsEncryptionSdk.Materials.{DecryptionMaterials, EncryptedDataKey, EncryptionMaterials}

  @padding_text "PKCS#1 v1.5 padding"
  @key_size_text "-bit RSA key"
  @strong_schemes [{:oaep, :sha256}, {:oaep, :sha384}, {:oaep, :sha512}]
  @all_schemes [:pkcs1_v1_5, {:oaep, :sha1} | @strong_schemes]

  setup_all do
    {:ok, weak: key_pair(2048), strong: key_pair(3072), suite: suite()}
  end

  setup do
    forget_warnings()
    on_exit(&forget_warnings/0)
  end

  describe "wrapping" do
    test "warns for PKCS#1 v1.5 with a strong key", %{strong: strong} do
      log = capture_log(fn -> wrap(keyring(:pkcs1_v1_5, strong)) end)

      assert log =~ "[warning]"
      assert log =~ @padding_text
      assert log =~ "{:oaep, :sha256}"
      refute log =~ @key_size_text
    end

    test "warns for a 2048-bit key with OAEP-SHA256", %{weak: weak} do
      log = capture_log(fn -> wrap(keyring({:oaep, :sha256}, weak)) end)

      assert log =~ "[warning]"
      assert log =~ "a 2048-bit RSA key"
      assert log =~ "3072 bits or more"
      refute log =~ @padding_text
    end

    test "warns at 3071 bits and not at 3072" do
      # Wrapping needs only an odd modulus of the right size, not a real key.
      under = %{public: {:RSAPublicKey, Integer.pow(2, 3071) - 1, 65_537}, private: nil}
      at = %{public: {:RSAPublicKey, Integer.pow(2, 3071) + 1, 65_537}, private: nil}

      at_log = capture_log(fn -> assert {:ok, _result} = wrap(keyring({:oaep, :sha256}, at)) end)
      assert at_log == ""

      under_log =
        capture_log(fn -> assert {:ok, _result} = wrap(keyring({:oaep, :sha256}, under)) end)

      assert under_log =~ "a 3071-bit RSA key"
    end

    test "logs both warnings when both apply", %{weak: weak} do
      log = capture_log(fn -> wrap(keyring(:pkcs1_v1_5, weak)) end)

      assert occurrences(log, @padding_text) == 1
      assert occurrences(log, @key_size_text) == 1
    end

    test "is silent for a 3072-bit key with every OAEP scheme", %{strong: strong} do
      for scheme <- [{:oaep, :sha1} | @strong_schemes] do
        assert capture_log(fn -> wrap(keyring(scheme, strong)) end) == ""
      end
    end

    test "logs each warning once across messages, keyrings and processes", %{weak: weak} do
      log =
        capture_log(fn ->
          for name <- ["key-1", "key-1", "key-2"], do: wrap(keyring(:pkcs1_v1_5, weak, name))
          Task.await(Task.async(fn -> wrap(keyring(:pkcs1_v1_5, weak, "key-3")) end))
        end)

      assert occurrences(log, @padding_text) == 1
      assert occurrences(log, @key_size_text) == 1
      assert log =~ ~s(key name "key-1")
      refute log =~ "key-2"
      refute log =~ "key-3"
    end

    test "names the keyring, escaped onto one line", %{strong: strong} do
      {:ok, keyring} =
        RawRsa.new("ns\nforged", "key\nforged", :pkcs1_v1_5, public_key: strong.public)

      log = capture_log(fn -> assert {:ok, _result} = wrap(keyring) end)

      assert log =~ ~S|(key namespace "ns\nforged", key name "key\nforged")|
      assert length(String.split(log, "\n", trim: true)) == 1
    end

    test "does not warn when wrapping fails" do
      {:ok, keyring} =
        RawRsa.new("ns", "key", :pkcs1_v1_5, public_key: {:RSAPublicKey, 12_345, 65_537})

      log =
        capture_log(fn ->
          assert {:error, :encryption_failed} = RawRsa.wrap_key(keyring, enc_materials())
        end)

      assert log == ""
    end

    test "warns through the client and a multi-keyring", %{weak: weak} do
      {:ok, multi} = Multi.new(generator: keyring(:pkcs1_v1_5, weak))

      log =
        capture_log(fn ->
          assert {:ok, _result} = Client.encrypt(Client.new(Default.new(multi)), "hello")
        end)

      assert log =~ @padding_text
      assert log =~ @key_size_text
    end
  end

  describe "decrypting" do
    test "creating keyrings and unwrapping never warn", %{weak: weak, suite: suite} do
      for scheme <- @all_schemes do
        # Wrapping is silenced here, then its record cleared, so only
        # construction and unwrapping can log.
        {{:ok, wrapped}, _log} = with_log(fn -> wrap(keyring(scheme, weak)) end)
        forget_warnings()

        log =
          capture_log(fn ->
            {:ok, unwrapped} =
              RawRsa.unwrap_key(
                keyring(scheme, weak),
                DecryptionMaterials.new_for_decrypt(suite, %{}),
                wrapped.encrypted_data_keys
              )

            assert unwrapped.plaintext_data_key == wrapped.plaintext_data_key
          end)

        assert log == "", "Unexpected log for #{inspect(scheme)}: #{log}"
      end
    end

    test "a data key of the wrong length logs nothing", %{weak: weak, suite: suite} do
      materials = DecryptionMaterials.new_for_decrypt(suite, %{})

      for scheme <- @all_schemes do
        ciphertext =
          :public_key.encrypt_public(
            :crypto.strong_rand_bytes(31),
            weak.public,
            RawRsa.padding_options(scheme)
          )

        edk = EncryptedDataKey.new("test-ns", "test-key", ciphertext)

        log =
          capture_log(fn ->
            assert {:error, :unable_to_decrypt_data_key} =
                     RawRsa.unwrap_key(keyring(scheme, weak), materials, [edk])
          end)

        assert log == "", "Unexpected log for #{inspect(scheme)}: #{log}"
      end
    end

    test "the documented migration reads old and new messages", %{weak: weak, strong: strong} do
      old_encrypt = keyring(:pkcs1_v1_5, weak, "key-1")
      new = keyring({:oaep, :sha256}, strong, "key-2")

      {{:ok, old_message}, _log} =
        with_log(fn -> Client.encrypt(Client.new(Default.new(old_encrypt)), "old") end)

      forget_warnings()

      log =
        capture_log(fn ->
          {:ok, new_message} = Client.encrypt(Client.new(Default.new(new)), "new")

          {:ok, old} = RawRsa.new("test-ns", "key-1", :pkcs1_v1_5, private_key: weak.private)
          {:ok, both} = Multi.new(children: [new, old])
          client = Client.new(Default.new(both))

          assert {:ok, %{plaintext: "old"}} = Client.decrypt(client, old_message.ciphertext)
          assert {:ok, %{plaintext: "new"}} = Client.decrypt(client, new_message.ciphertext)
        end)

      assert log == ""
    end
  end

  test "the documented module log level silences both warnings", %{weak: weak} do
    on_exit(fn -> Logger.delete_module_level(RawRsa) end)
    Logger.put_module_level(RawRsa, :error)

    assert capture_log(fn -> assert {:ok, _result} = wrap(keyring(:pkcs1_v1_5, weak)) end) == ""
  end

  test "the warnings hold no key material, data key or encryption context", %{weak: weak} do
    context = %{"context-name" => "context-value"}
    {:RSAPublicKey, modulus, _public_exponent} = weak.public

    {{:ok, result}, log} =
      with_log([metadata: :all], fn ->
        RawRsa.wrap_key(keyring(:pkcs1_v1_5, weak), enc_materials(context))
      end)

    assert log =~ @padding_text
    assert log =~ @key_size_text

    [edk] = result.encrypted_data_keys
    private_exponent = elem(weak.private, 4)

    for secret <- [result.plaintext_data_key, edk.ciphertext], text <- renderings(secret) do
      refute log =~ text
    end

    for integer <- [modulus, private_exponent],
        text <- [Integer.to_string(integer) | renderings(:binary.encode_unsigned(integer))] do
      refute log =~ text
    end

    refute log =~ "context-name"
    refute log =~ "context-value"
  end

  defp renderings(binary) do
    [
      binary,
      inspect(binary, limit: :infinity),
      Base.encode64(binary),
      Base.encode16(binary),
      Base.encode16(binary, case: :lower)
    ]
  end

  defp key_pair(bits) do
    private_key = :public_key.generate_key({:rsa, bits, 65_537})
    %{private: private_key, public: {:RSAPublicKey, elem(private_key, 2), elem(private_key, 3)}}
  end

  defp keyring(scheme, pair, name \\ "test-key") do
    {:ok, keyring} =
      RawRsa.new("test-ns", name, scheme, public_key: pair.public, private_key: pair.private)

    keyring
  end

  defp wrap(keyring), do: RawRsa.wrap_key(keyring, enc_materials())

  defp enc_materials(context \\ %{}), do: EncryptionMaterials.new_for_encrypt(suite(), context)

  defp suite, do: AlgorithmSuite.aes_256_gcm_hkdf_sha512_commit_key()

  defp occurrences(log, text), do: length(String.split(log, text)) - 1

  defp forget_warnings do
    for weakness <- [:padding, :key_size] do
      :persistent_term.erase({RawRsa, :warned, weakness})
    end

    :ok
  end
end
