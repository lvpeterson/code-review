"""Non-HTTP entry points are listed, with no finding."""
from languages.ruby.engine import entry_points
from languages.ruby.engine.project import get_project, reset_cache


def _find(tmp_path, **files):
    for rel, text in files.items():
        p = tmp_path / rel.replace("__", "/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    reset_cache()
    return [(e.kind, e.handler_name) for e in entry_points.find(get_project(tmp_path))]


def test_jobs_and_workers(tmp_path):
    code = '''class ApplicationJob < ActiveJob::Base
end
class MailJob < ApplicationJob
  def perform(id); end
end
class SyncWorker
  include Sidekiq::Job
  def perform(id); end
end
class OldWorker
  include Sidekiq::Worker
  def perform; end
end
class Legacy
  @queue = :low
  def self.perform(id); end
end
class Plain
  def perform; end
end
class AlsoPlain
  def self.perform; end
end
'''
    assert _find(tmp_path, **{"app__jobs__x.rb": code}) == [
        ("ActiveJob", "MailJob.perform"), ("SidekiqJob", "SyncWorker.perform"),
        ("SidekiqJob", "OldWorker.perform"), ("ResqueJob", "Legacy.perform")]


def test_cable_channel_actions_and_mailbox(tmp_path):
    code = '''class ChatChannel < ApplicationCable::Channel
  def subscribed; end
  def unsubscribed; end
  def speak(data); end
  private
  def helper; end
end
class InboxMailbox < ApplicationMailbox
  def process; end
end
'''
    assert _find(tmp_path, **{"app__channels__x.rb": code}) == [
        ("CableAction", "ChatChannel.subscribed"), ("CableAction", "ChatChannel.speak"),
        ("Mailbox", "InboxMailbox.process")]


def test_rake_tasks(tmp_path):
    rake = '''namespace :db do
  desc "x"
  task :prune, [:days] => :environment do |t, args|
  end
end
task default: :spec
'''
    assert _find(tmp_path, **{"lib__tasks__x.rake": rake}) == [("RakeTask", "db:prune"), ("RakeTask", "default")]


def test_graphql_root_types(tmp_path):
    code = '''class AppSchema < GraphQL::Schema
  query Types::QueryType
  mutation Types::MutationType
end
module Types
  class QueryType < Types::BaseObject
    field :user, Types::UserType
    field "orders", [String]
  end
  class MutationType < Types::BaseObject
  end
  class UserType < Types::BaseObject
    field :email, String
  end
end
'''
    assert _find(tmp_path, **{"app__graphql__x.rb": code}) == [
        ("QueryMapping", "Types::QueryType.user"), ("QueryMapping", "Types::QueryType.orders"),
        ("MutationMapping", "Types::MutationType")]
