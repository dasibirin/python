# class Project:
#     name= ''
#     list = ['task1', 'task2']
#
#     def Progect(self, name, list):
#         self.name=name
#         self.list= list
#
#
#     def Add_project(self, ):
#
#
#
#  class Task:
#      def Task(self, name, status, team_member):
#          self.name= name
#          self.status= status
#          self.team_member= team_member
#
#
#   class TeamMember:
#       def TeamMember(self, teamMemberName, task):
#           self.te= teamMemberName
class Project :
   def __init__(self,name,tasks):
      self.name = name
      self.tasks =tasks
   def addProject(self,task):
       self.tasks.append(task)

class Task:
    def __init__(self, name,  team_member=None):
          self.name= name
          self.status= 0
          self.team_member= team_member
    def changeStatus(self, team_member):
        if team_member is None:
            print("אין איש צוות המבצע את השינוי")
            return

        if team_member is not self.team_member and team_member.score < 5:
            print("אין הרשאה לשנות את הסטטוס")
            return

        if self.status < 2:
            self.status += 1
            print("הסטטוס של המשימה", self.name, "שונה ל:", self.status)
        else:
            print("המשימה", self.name, "כבר הושלמה")


class TeamMember:
   def __init__(self, id, name, tasks):
      self.id = id
      self.name = name
      self.tasks = tasks
      self.score = 0
team_member1 = TeamMember(1, "Alice", [])
team_member2 = TeamMember(2, "Bob", [])
# יצירת פרויקט ומשימות לדוגמה
project = Project("פרויקט בית ספר", [])

task1 = Task("כתיבת דו״ח", team_member1)
task2 = Task("בניית המצגת", team_member2)

team_member1.tasks.append(task1)
team_member2.tasks.append(task2)

project.addProject(task1)
project.addProject(task2)

print("פרויקט:", project.name)
print("חברי צוות:", team_member1.name, team_member2.name)

# בדיקות הרשאה ושינוי סטטוס
team_member1.score = 5

task1.changeStatus(team_member2)
task1.changeStatus(team_member1)
task1.changeStatus(team_member1)
task1.changeStatus(team_member1)

print("סטטוס סופי:", task1.status)

