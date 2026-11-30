defmodule CredoAsh.ConcurrencyAndLiveViewChecksTest do
  use ExUnit.Case, async: true

  alias Credo.SourceFile

  alias CredoAsh.Check.Warning.{
    NonAtomicStateTransition,
    ResourceLevelRequirePairing,
    UnfilteredUpsertPubSub,
    UnsafeLiveViewFormErrors,
    UnsafeLiveViewHead,
    UpsertNoOpMissingCondition
  }

  defp run_check(check, code, filename \\ "lib/example.ex") do
    code
    |> SourceFile.parse(filename)
    |> check.run([])
  end

  describe "UpsertNoOpMissingCondition" do
    test "flags upsert_fields [] missing upsert_condition and return_skipped_upsert?" do
      code = """
      defmodule MyApp.Like do
        use Ash.Resource, data_layer: AshPostgres.DataLayer

        actions do
          create :like do
            upsert? true
            upsert_identity :one_per_post
            upsert_fields []
          end
        end
      end
      """

      assert [issue] = run_check(UpsertNoOpMissingCondition, code)
      assert issue.line_no == 8
      assert issue.message =~ "upsert_condition"
      assert issue.message =~ "return_skipped_upsert?"
    end

    test "flags upsert_fields [] missing only return_skipped_upsert?" do
      code = """
      defmodule MyApp.Like do
        use Ash.Resource, data_layer: AshPostgres.DataLayer

        actions do
          create :like do
            upsert? true
            upsert_fields []
            upsert_condition expr(false)
          end
        end
      end
      """

      assert [issue] = run_check(UpsertNoOpMissingCondition, code)
      assert issue.message =~ "return_skipped_upsert?"
      refute issue.message =~ "upsert_condition"
    end

    test "allows upsert_fields [] when both upsert_condition and return_skipped_upsert? true are set" do
      code = """
      defmodule MyApp.Like do
        use Ash.Resource, data_layer: AshPostgres.DataLayer

        actions do
          create :like do
            upsert? true
            upsert_fields []
            upsert_condition expr(false)
            return_skipped_upsert? true
          end
        end
      end
      """

      assert [] == run_check(UpsertNoOpMissingCondition, code)
    end
  end

  describe "NonAtomicStateTransition" do
    test "flags transition_state in require_atomic? false update without always_atomic?: true" do
      code = """
      defmodule MyApp.Order do
        use Ash.Resource, extensions: [AshStateMachine]

        actions do
          update :cancel do
            require_atomic? false
            change transition_state(:canceled)
          end
        end
      end
      """

      assert [issue] = run_check(NonAtomicStateTransition, code)
      assert issue.line_no == 7
    end

    test "allows transition_state when always_atomic?: true is set or action is atomic" do
      code = """
      defmodule MyApp.Order do
        use Ash.Resource, extensions: [AshStateMachine]

        actions do
          update :cancel do
            require_atomic? false
            change transition_state(:canceled), always_atomic?: true
          end

          update :deliver do
            change transition_state(:delivered)
          end
        end
      end
      """

      assert [] == run_check(NonAtomicStateTransition, code)
    end
  end

  describe "ResourceLevelRequirePairing" do
    test "flags RequirePairing in top-level changes do block" do
      code = """
      defmodule MyApp.Note do
        use Ash.Resource, data_layer: AshPostgres.DataLayer

        changes do
          change {RegentAgents.RequirePairing, repo: MyApp.Repo}, on: [:create, :update]
        end
      end
      """

      assert [issue] = run_check(ResourceLevelRequirePairing, code)
      assert issue.line_no == 5
    end

    test "allows RequirePairing inside individual actions" do
      code = """
      defmodule MyApp.Note do
        use Ash.Resource, data_layer: AshPostgres.DataLayer

        actions do
          update :rename do
            require_atomic? false
            change {RegentAgents.RequirePairing, repo: MyApp.Repo}
          end
        end
      end
      """

      assert [] == run_check(ResourceLevelRequirePairing, code)
    end
  end

  describe "UnfilteredUpsertPubSub" do
    test "flags publish and publish_all :create without filter on skippable upsert" do
      code = """
      defmodule MyApp.Vote do
        use Ash.Resource, notifiers: [Ash.Notifier.PubSub]

        actions do
          create :cast do
            upsert? true
            upsert_fields []
            upsert_condition expr(false)
            return_skipped_upsert? true
          end
        end

        pub_sub do
          publish :cast, ["poll", :poll_id], event: "poll_changed"
          publish_all :create, "votes"
        end
      end
      """

      assert [first, second] = run_check(UnfilteredUpsertPubSub, code)
      assert first.line_no == 14
      assert second.line_no == 15
    end

    test "allows keyword filter and do-block filter" do
      code = """
      defmodule MyApp.Vote do
        use Ash.Resource, notifiers: [Ash.Notifier.PubSub]

        actions do
          create :cast do
            upsert? true
            upsert_fields []
            upsert_condition expr(false)
            return_skipped_upsert? true
          end
        end

        pub_sub do
          publish :cast, ["poll", :poll_id],
            event: "poll_changed",
            filter: &(!Ash.Resource.get_metadata(&1.data, :upsert_skipped))

          publish_all :create, "votes" do
            filter &(!Ash.Resource.get_metadata(&1.data, :upsert_skipped))
          end
        end
      end
      """

      assert [] == run_check(UnfilteredUpsertPubSub, code)
    end

    test "allows section-level pub_sub filter" do
      code = """
      defmodule MyApp.Message do
        use Ash.Resource, notifiers: [Ash.Notifier.PubSub]

        actions do
          create :send do
            upsert? true
            upsert_fields []
            upsert_condition expr(false)
            return_skipped_upsert? true
          end
        end

        pub_sub do
          filter &(!Ash.Resource.get_metadata(&1.data, :upsert_skipped))
          publish :send, ["room", :room_id], event: "posted"
        end
      end
      """

      assert [] == run_check(UnfilteredUpsertPubSub, code)
    end
  end

  describe "UnsafeLiveViewFormErrors" do
    test "flags bare non-empty list match on FormErrors.details/1" do
      code = """
      defmodule MyAppWeb.RoomsLive do
        def handle_error(error) do
          [%{message: why} | _] = FormErrors.details(error)
          why
        end
      end
      """

      assert [issue] =
               run_check(UnsafeLiveViewFormErrors, code, "lib/my_app_web/live/rooms_live.ex")

      assert issue.line_no == 3
    end

    test "allows case match on FormErrors.details/1" do
      code = """
      defmodule MyAppWeb.RoomsLive do
        def handle_error(error) do
          case FormErrors.details(error) do
            [%{message: why} | _] -> why
            [] -> "Fallback"
          end
        end
      end
      """

      assert [] == run_check(UnsafeLiveViewFormErrors, code, "lib/my_app_web/live/rooms_live.ex")
    end
  end

  describe "UnsafeLiveViewHead" do
    test "flags dynamic hd/1 in Elixir code and ~H templates inside LiveViews" do
      code = """
      defmodule MyAppWeb.ExampleLive do
        use MyAppWeb, :live_view

        @looks [:a, :b]
        @first hd(@looks)

        def pick(items), do: hd(items)

        def render(assigns) do
          ~H\"\"\"
          <input value={hd(@wallets)} />
          \"\"\"
        end
      end
      """

      issues = run_check(UnsafeLiveViewHead, code, "lib/my_app_web/live/example_live.ex")
      assert Enum.map(issues, & &1.line_no) == [7, 11]
    end

    test "ignores non-LiveView modules" do
      code = """
      defmodule MyApp.Helper do
        def first_item(items), do: hd(items)
      end
      """

      assert [] == run_check(UnsafeLiveViewHead, code, "lib/my_app/helper.ex")
    end
  end
end
